// SPDX-License-Identifier: Apache-2.0
//! Web session cookies: the `kipu_session` cookie, the hashed form that is stored, and expiry
//! times.
//!
//! The cookie carries 32 random bytes in hex. Only the SHA-256 of that text is stored, so a copy
//! of the database cannot be replayed as a cookie.

use axum::http::HeaderMap;
use kipu_core::{timestamp, Digest};

use crate::csrf;

/// Name of the session cookie.
pub const COOKIE_NAME: &str = "kipu_session";
/// Random bytes in each session value.
const SESSION_BYTES: usize = 32;
const COOKIE_PREFIX: &str = "kipu_session=";
const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_HOUR: i64 = 3_600;
const SECONDS_PER_MINUTE: i64 = 60;
/// Days from 0000-03-01 to 1970-01-01 (the era origin used by `days_from_civil`).
const DAYS_TO_UNIX_EPOCH: i64 = 719_468;
/// Days in one 400-year Gregorian era.
const DAYS_PER_ERA: i64 = 146_097;

/// A new session value: 32 random bytes, hex-encoded. The caller stores only its hash.
#[must_use]
pub fn new_cookie_value() -> String {
    csrf::random_token(SESSION_BYTES)
}

/// The lowercase hex SHA-256 of a cookie value, which is the form kept in the database.
#[must_use]
pub fn hash_cookie_value(value: &str) -> String {
    Digest::sha256_of(value.as_bytes()).hex()
}

/// Whether cookies must carry `Secure`: true when the public address is https.
#[must_use]
pub fn secure_for(base_url: &str) -> bool {
    base_url.starts_with("https://")
}

/// Set-Cookie value that stores `value` for `days` days, the session lifetime from
/// `[retention] session_days`.
#[must_use]
pub fn set_cookie(value: &str, secure: bool, days: i64) -> String {
    let max_age = days.saturating_mul(SECONDS_PER_DAY);
    format!(
        "{COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{}",
        secure_suffix(secure)
    )
}

/// Set-Cookie value that expires the session cookie at once.
#[must_use]
pub fn clear_cookie(secure: bool) -> String {
    format!(
        "{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{}",
        secure_suffix(secure)
    )
}

/// The `Secure` attribute of a Set-Cookie value, or nothing on an address without TLS.
pub(crate) fn secure_suffix(secure: bool) -> &'static str {
    if secure {
        "; Secure"
    } else {
        ""
    }
}

/// The session value from the request's `Cookie` header, if one is present and non-empty.
#[must_use]
pub fn from_headers(headers: &HeaderMap) -> Option<String> {
    crate::http::cookie_value(headers, COOKIE_PREFIX)
}

/// The moment a session created now expires after `days` days, as `YYYY-MM-DDTHH:MM:SSZ`.
///
/// The clock always yields a canonical timestamp, so the fallback is not expected to run. If it
/// did, the session would expire at once, which fails closed.
#[must_use]
pub fn expires_at_from_now(days: i64) -> String {
    let now = timestamp::now_rfc3339();
    plus_seconds(&now, days.saturating_mul(SECONDS_PER_DAY)).unwrap_or(now)
}

/// `now_rfc3339` moved by `seconds` (negative moves it back), in the same canonical form.
///
/// Returns `None` when `now_rfc3339` is not canonical, when the arithmetic overflows, or when the
/// result falls outside years 0000 to 9999.
#[must_use]
pub fn plus_seconds(now_rfc3339: &str, seconds: i64) -> Option<String> {
    let total = unix_seconds(now_rfc3339)?.checked_add(seconds)?;
    let (year, month, day) = civil_from_days(total.div_euclid(SECONDS_PER_DAY));
    if !(0..=9999).contains(&year) {
        return None;
    }
    let time_of_day = total.rem_euclid(SECONDS_PER_DAY);
    let hour = time_of_day / SECONDS_PER_HOUR;
    let minute = time_of_day % SECONDS_PER_HOUR / SECONDS_PER_MINUTE;
    let second = time_of_day % SECONDS_PER_MINUTE;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Unix seconds of a canonical `YYYY-MM-DDTHH:MM:SSZ` timestamp.
fn unix_seconds(text: &str) -> Option<i64> {
    if !timestamp::is_canonical(text) {
        return None;
    }
    let field = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let days = days_from_civil(field(0..4)?, field(5..7)?, field(8..10)?);
    let seconds_of_day =
        field(11..13)? * SECONDS_PER_HOUR + field(14..16)? * SECONDS_PER_MINUTE + field(17..19)?;
    Some(days * SECONDS_PER_DAY + seconds_of_day)
}

/// Days since 1970-01-01 of a proleptic Gregorian date. Howard Hinnant's `days_from_civil`:
/// the year starts on 1 March so that the leap day closes each year, and each 400-year era is
/// a whole number of days, so leap years and century rules need no special cases beyond the
/// divisions below. Inputs must be a valid calendar date, which `is_canonical` guarantees.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let march_based_year = if month <= 2 { year - 1 } else { year };
    let era = march_based_year.div_euclid(400);
    let year_of_era = march_based_year - era * 400;
    let march_based_month = (month + 9) % 12;
    let day_of_march_year = (153 * march_based_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_march_year;
    era * DAYS_PER_ERA + day_of_era - DAYS_TO_UNIX_EPOCH
}

/// The `(year, month, day)` of a day count since 1970-01-01: the inverse of `days_from_civil`,
/// also from Howard Hinnant's notes.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + DAYS_TO_UNIX_EPOCH;
    let era = shifted.div_euclid(DAYS_PER_ERA);
    let day_of_era = shifted - era * DAYS_PER_ERA;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_march_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_based_month = (5 * day_of_march_year + 2) / 153;
    let day = day_of_march_year - (153 * march_based_month + 2) / 5 + 1;
    let month = if march_based_month < 10 {
        march_based_month + 3
    } else {
        march_based_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, HeaderValue};

    fn cookie_headers(line: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(line).unwrap());
        headers
    }

    #[test]
    fn epoch_is_day_zero_and_day_zero_is_the_epoch() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn civil_and_day_counts_round_trip_across_centuries() {
        for days in (-200_000..200_000).step_by(37) {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(
                days_from_civil(year, month, day),
                days,
                "{year}-{month}-{day}"
            );
        }
    }

    #[test]
    fn adds_seconds_within_a_day() {
        assert_eq!(
            plus_seconds("2026-12-16T10:00:00Z", 90).as_deref(),
            Some("2026-12-16T10:01:30Z")
        );
    }

    #[test]
    fn rolls_over_a_day_a_month_and_a_year() {
        assert_eq!(
            plus_seconds("2026-12-31T23:59:59Z", 1).as_deref(),
            Some("2027-01-01T00:00:00Z")
        );
        assert_eq!(
            plus_seconds("2026-01-31T12:00:00Z", 86_400).as_deref(),
            Some("2026-02-01T12:00:00Z")
        );
    }

    #[test]
    fn leap_day_is_honoured_in_a_leap_year_and_skipped_otherwise() {
        assert_eq!(
            plus_seconds("2028-02-28T12:00:00Z", 86_400).as_deref(),
            Some("2028-02-29T12:00:00Z")
        );
        assert_eq!(
            plus_seconds("2027-02-28T12:00:00Z", 86_400).as_deref(),
            Some("2027-03-01T12:00:00Z")
        );
        assert_eq!(
            plus_seconds("2028-02-29T00:00:00Z", 365 * 86_400).as_deref(),
            Some("2029-02-28T00:00:00Z")
        );
    }

    #[test]
    fn a_century_that_is_not_a_leap_year_has_no_february_29() {
        assert_eq!(
            plus_seconds("1900-02-28T00:00:00Z", 86_400).as_deref(),
            Some("1900-03-01T00:00:00Z")
        );
        assert_eq!(
            plus_seconds("2000-02-28T00:00:00Z", 86_400).as_deref(),
            Some("2000-02-29T00:00:00Z")
        );
    }

    #[test]
    fn negative_seconds_move_backwards_across_a_year() {
        assert_eq!(
            plus_seconds("2027-01-01T00:00:00Z", -1).as_deref(),
            Some("2026-12-31T23:59:59Z")
        );
    }

    #[test]
    fn seven_days_from_a_known_moment() {
        assert_eq!(
            plus_seconds("2026-12-16T10:00:00Z", 7 * SECONDS_PER_DAY).as_deref(),
            Some("2026-12-23T10:00:00Z")
        );
    }

    #[test]
    fn refuses_non_canonical_input_and_out_of_range_results() {
        assert_eq!(plus_seconds("garbage", 1), None);
        assert_eq!(plus_seconds("2026-12-16T10:00:00+00:00", 1), None);
        assert_eq!(plus_seconds("2026-02-30T10:00:00Z", 1), None);
        assert_eq!(plus_seconds("9999-12-31T23:59:59Z", 1), None);
        assert_eq!(plus_seconds("2026-12-16T10:00:00Z", i64::MAX), None);
    }

    #[test]
    fn expiry_from_now_is_canonical_and_in_the_future() {
        let expires = expires_at_from_now(7);
        assert!(timestamp::is_canonical(&expires), "{expires}");
        assert!(expires.as_str() > timestamp::now_rfc3339().as_str());
    }

    #[test]
    fn cookie_values_are_hex_and_differ() {
        let first = new_cookie_value();
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first, new_cookie_value());
    }

    #[test]
    fn stored_form_is_sha256_hex_and_never_the_value() {
        let hash = hash_cookie_value("abc");
        assert_eq!(
            hash,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(hash, "abc");
    }

    #[test]
    fn set_cookie_is_http_only_lax_and_path_wide_with_max_age() {
        let cookie = set_cookie("v", false, 7);
        assert!(cookie.starts_with("kipu_session=v;"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Path=/"));
        assert!(cookie.contains("Max-Age=604800"));
        assert!(!cookie.contains("Secure"));
    }

    #[test]
    fn secure_flag_follows_the_flag_and_the_https_scheme() {
        assert!(set_cookie("v", true, 7).ends_with("; Secure"));
        assert!(clear_cookie(true).ends_with("; Secure"));
        assert!(secure_for("https://kipu.example.org"));
        assert!(!secure_for("http://127.0.0.1:8080"));
    }

    #[test]
    fn clear_cookie_expires_the_session() {
        let cookie = clear_cookie(false);
        assert!(cookie.starts_with("kipu_session=;"));
        assert!(cookie.contains("Max-Age=0"));
    }

    #[test]
    fn cookie_is_found_among_other_cookies() {
        let headers = cookie_headers("theme=dark; kipu_session=abc; kipu_csrf=x");
        assert_eq!(from_headers(&headers).as_deref(), Some("abc"));
    }

    #[test]
    fn missing_empty_or_look_alike_cookie_is_none() {
        assert!(from_headers(&HeaderMap::new()).is_none());
        assert!(from_headers(&cookie_headers("kipu_session=; x=1")).is_none());
        assert!(from_headers(&cookie_headers("kipu_session_old=zzz")).is_none());
        assert!(from_headers(&cookie_headers("kipu_csrf=abc")).is_none());
    }
}
