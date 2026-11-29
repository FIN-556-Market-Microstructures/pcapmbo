//! US Eastern Time, for turning ITCH timestamps (nanoseconds since midnight
//! Eastern) into epoch time. No time zone database is needed: US daylight
//! saving rules are fixed by law. From 2007: second Sunday of March to first
//! Sunday of November. 1987 to 2006: first Sunday of April to last Sunday of
//! October. Earlier years aren't supported.

use std::fmt;
use std::str::FromStr;

const NS_PER_SEC: i64 = 1_000_000_000;
const SECS_PER_DAY: i64 = 86_400;
const EST: i64 = -5 * 3600;
const EDT: i64 = -4 * 3600;

/// A calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl Date {
    /// `None` unless it's a real date from 1987 on.
    pub fn new(year: i32, month: u32, day: u32) -> Option<Date> {
        let valid = year >= 1987
            && (1..=12).contains(&month)
            && (1..=days_in_month(year, month)).contains(&day);
        valid.then_some(Date { year, month, day })
    }

    /// Days since 1970-01-01.
    pub fn days_since_epoch(self) -> i64 {
        days_from_civil(self.year, self.month, self.day)
    }

    fn from_days(days: i64) -> Date {
        let (year, month, day) = civil_from_days(days);
        Date { year, month, day }
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for Date {
    type Err = String;

    /// `YYYY-MM-DD` or `YYYYMMDD`.
    fn from_str(s: &str) -> Result<Date, String> {
        let digits: String = s.chars().filter(|c| *c != '-').collect();
        let bad = || format!("not a date (expected YYYY-MM-DD): {s:?}");
        if digits.len() != 8 || !digits.chars().all(|c| c.is_ascii_digit()) {
            return Err(bad());
        }
        let n = |r: std::ops::Range<usize>| digits[r].parse::<u32>().unwrap();
        Date::new(n(0..4) as i32, n(4..6), n(6..8)).ok_or_else(bad)
    }
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's algorithm: days since 1970-01-01 for a proleptic
/// Gregorian date.
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = (yoe + era * 400 + i64::from(m <= 2)) as i32;
    (y, m, d)
}

/// 0 = Sunday.
fn weekday(days: i64) -> i64 {
    (days + 4).rem_euclid(7) // 1970-01-01 was a Thursday
}

/// Day of the month of the `n`th Sunday (1-based), or the last one if `n` is 0.
fn sunday(year: i32, month: u32, n: u32) -> u32 {
    if n == 0 {
        let last = days_in_month(year, month);
        let w = weekday(days_from_civil(year, month, last));
        last - w as u32
    } else {
        let w = weekday(days_from_civil(year, month, 1));
        1 + ((7 - w) % 7) as u32 + 7 * (n - 1)
    }
}

/// UTC offset in seconds in force at 00:00 local time on `date`. Daylight
/// saving starts and ends at 02:00 local, so midnight on the day it starts
/// is still standard time and midnight on the day it ends is still daylight
/// time.
pub fn utc_offset_at_midnight(date: Date) -> i64 {
    let (start, end) = if date.year >= 2007 {
        (
            Date {
                year: date.year,
                month: 3,
                day: sunday(date.year, 3, 2),
            },
            Date {
                year: date.year,
                month: 11,
                day: sunday(date.year, 11, 1),
            },
        )
    } else {
        (
            Date {
                year: date.year,
                month: 4,
                day: sunday(date.year, 4, 1),
            },
            Date {
                year: date.year,
                month: 10,
                day: sunday(date.year, 10, 0),
            },
        )
    };
    if date > start && date <= end {
        EDT
    } else {
        EST
    }
}

/// Midnight Eastern Time on `date`, in nanoseconds since the UNIX epoch.
pub fn eastern_midnight_ns(date: Date) -> u64 {
    let secs = date.days_since_epoch() * SECS_PER_DAY - utc_offset_at_midnight(date);
    (secs * NS_PER_SEC) as u64
}

/// The Eastern Time date of an instant given in nanoseconds since the epoch.
pub fn eastern_date(ts_ns: u64) -> Date {
    let ts = ts_ns as i64;
    let utc_day = ts.div_euclid(SECS_PER_DAY * NS_PER_SEC);
    // Eastern is 4-5 hours behind UTC, so the local date is the UTC date or
    // the day before it.
    let today = Date::from_days(utc_day);
    if ts >= eastern_midnight_ns(today) as i64 {
        today
    } else {
        Date::from_days(utc_day - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Date {
        s.parse().unwrap()
    }

    #[test]
    fn civil_round_trip() {
        for days in -1000..40_000 {
            let date = Date::from_days(days);
            assert_eq!(date.days_since_epoch(), days);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(d("2025-02-03").days_since_epoch(), 20_122);
    }

    #[test]
    fn dst_boundaries_2025() {
        // 2025: daylight time from Sun 9 March to Sun 2 November.
        assert_eq!(utc_offset_at_midnight(d("2025-03-08")), EST);
        assert_eq!(utc_offset_at_midnight(d("2025-03-09")), EST);
        assert_eq!(utc_offset_at_midnight(d("2025-03-10")), EDT);
        assert_eq!(utc_offset_at_midnight(d("2025-11-02")), EDT);
        assert_eq!(utc_offset_at_midnight(d("2025-11-03")), EST);
    }

    #[test]
    fn old_rules_before_2007() {
        // 2006: first Sunday of April (2nd) to last Sunday of October (29th).
        assert_eq!(utc_offset_at_midnight(d("2006-04-02")), EST);
        assert_eq!(utc_offset_at_midnight(d("2006-04-03")), EDT);
        assert_eq!(utc_offset_at_midnight(d("2006-10-29")), EDT);
        assert_eq!(utc_offset_at_midnight(d("2006-10-30")), EST);
    }

    #[test]
    fn midnight_and_date_of_an_instant() {
        // 2025-02-03 00:00 EST = 05:00 UTC
        assert_eq!(
            eastern_midnight_ns(d("2025-02-03")),
            1_738_558_800 * 1_000_000_000
        );
        // 2025-07-01 00:00 EDT = 04:00 UTC
        assert_eq!(
            eastern_midnight_ns(d("2025-07-01")),
            1_751_342_400 * 1_000_000_000
        );
        // 2025-02-03 04:59:59 UTC is still 2 Feb in New York; 05:00 is the 3rd
        let five_utc = 1_738_558_800 * 1_000_000_000u64;
        assert_eq!(eastern_date(five_utc - 1), d("2025-02-02"));
        assert_eq!(eastern_date(five_utc), d("2025-02-03"));
        // 00:00 UTC on the 4th is 19:00 on the 3rd in New York
        let hour = 3600 * 1_000_000_000;
        assert_eq!(eastern_date(five_utc + 19 * hour), d("2025-02-03"));
        assert_eq!(eastern_date(five_utc + 24 * hour - 1), d("2025-02-03"));
        assert_eq!(eastern_date(five_utc + 24 * hour), d("2025-02-04"));
    }

    #[test]
    fn parsing() {
        assert_eq!(d("20250203"), d("2025-02-03"));
        assert!("2025-02-30".parse::<Date>().is_err());
        assert!("2025-2-3".parse::<Date>().is_err());
        assert!("1980-01-01".parse::<Date>().is_err());
        assert_eq!(d("2024-02-29").to_string(), "2024-02-29");
    }
}
