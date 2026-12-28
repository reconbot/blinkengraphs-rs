use serde::{Serialize, Serializer};
use std::fmt;

/// Seconds since 1970, which is all a certificate's times and "now" need.
pub type Time = i64;

pub(crate) const DAY: Time = 86_400;

/// A calendar day in UTC, counted from 1970-01-01. Registries differ in how they write the time
/// of day, so only the day is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day(i64);

impl Day {
    /// https://howardhinnant.github.io/date_algorithms.html#days_from_civil
    pub fn new(year: i64, month: i64, day: i64) -> Option<Day> {
        if !(1901..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day)
        {
            return None;
        }
        let y = if month <= 2 { year - 1 } else { year };
        let (era, of_era) = (y / 400, y % 400);
        let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
        let days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
        Some(Day(era * 146_097 + days - 719_468))
    }

    /// The day in the first ten characters of `2027-02-23T01:00:00Z`.
    pub fn read(text: &str) -> Option<Day> {
        let day: String = text.chars().take(10).collect();
        let parts: Option<Vec<i64>> = day.split('-').map(|p| p.parse().ok()).collect();
        match parts?[..] {
            [y, m, d] => Day::new(y, m, d),
            _ => None,
        }
    }

    pub(crate) fn since_1970(days: i64) -> Day {
        Day(days)
    }

    pub fn of(time: Time) -> Day {
        Day(time.div_euclid(DAY))
    }

    /// When it starts.
    pub fn time(self) -> Time {
        self.0 * DAY
    }
}

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let z = self.0 + 719_468;
        let (era, of_era) = (z.div_euclid(146_097), z.rem_euclid(146_097));
        let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
        let of_year = of_era - (365 * year + year / 4 - year / 100);
        let m = (5 * of_year + 2) / 153;
        let month = if m < 10 { m + 3 } else { m - 9 };
        let year = era * 400 + year + i64::from(month <= 2);
        write!(
            f,
            "{year:04}-{month:02}-{:02}",
            of_year - (153 * m + 2) / 5 + 1
        )
    }
}

impl Serialize for Day {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// Whole days until `end`, a part of one counting as one; negative once it has passed.
pub(crate) fn days_left(end: Time, now: Time) -> i64 {
    -(now - end).div_euclid(DAY)
}
