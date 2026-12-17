// SPDX-License-Identifier: Apache-2.0
//! Dates for people: `2026-12-16T11:09:08Z` as `16 Dec 2026`, with the exact time kept in a
//! `<time>` element for hover and for assistive technology.

use maud::{html, Markup};

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `16 Dec 2026` for an RFC 3339 timestamp, or the text unchanged when it is not one.
#[must_use]
pub fn human_date(timestamp: &str) -> String {
    parts(timestamp).map_or_else(
        || timestamp.to_owned(),
        |(year, month, day)| format!("{day} {} {year}", MONTHS[month - 1]),
    )
}

/// Year, month (1 to 12) and day of the leading `YYYY-MM-DD`.
fn parts(timestamp: &str) -> Option<(&str, usize, u32)> {
    let date = timestamp.get(..10)?;
    let year = date.get(..4)?;
    let month: usize = date.get(5..7)?.parse().ok()?;
    let day: u32 = date.get(8..10)?.parse().ok()?;
    let shaped = date.as_bytes().get(4) == Some(&b'-') && date.as_bytes().get(7) == Some(&b'-');
    let valid = year.bytes().all(|b| b.is_ascii_digit()) && (1..=12).contains(&month);
    (shaped && valid && (1..=31).contains(&day)).then_some((year, month, day))
}

/// A `<time>` element showing the human date, with the full timestamp as its title. Empty input
/// gives a dash.
#[must_use]
pub fn time_text(timestamp: &str) -> Markup {
    html! {
        @if timestamp.is_empty() {
            "-"
        } @else {
            time datetime=(timestamp) title=(timestamp) { (human_date(timestamp)) }
        }
    }
}

#[cfg(test)]
#[path = "dates_tests.rs"]
mod dates_tests;
