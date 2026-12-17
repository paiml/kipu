// SPDX-License-Identifier: Apache-2.0
//! RFC 3339 UTC timestamps with whole seconds, the only form manifests and audit rows use.

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

/// Length of `YYYY-MM-DDTHH:MM:SSZ`.
const LEN: usize = 20;

/// The current time as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn now_rfc3339() -> String {
    let now = OffsetDateTime::now_utc();
    let whole = now.replace_nanosecond(0).unwrap_or(now);
    whole.format(&Rfc3339).unwrap_or_default()
}

/// Whether `text` is exactly `YYYY-MM-DDTHH:MM:SSZ`: four-digit year, a real calendar date and
/// time, no offset, no fraction and no leap second.
#[must_use]
pub fn is_canonical(text: &str) -> bool {
    text.len() == LEN
        && PrimitiveDateTime::parse(
            text,
            format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z"),
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_canonical() {
        let now = now_rfc3339();
        assert_eq!(now.len(), LEN);
        assert!(is_canonical(&now), "{now}");
    }

    #[test]
    fn accepts_a_plain_utc_timestamp() {
        assert!(is_canonical("2026-12-15T10:11:00Z"));
        assert!(is_canonical("2024-02-29T23:59:59Z"));
    }

    #[test]
    fn refuses_every_other_spelling() {
        for text in [
            "",
            "2026-12-15T10:11:00",
            "2026-12-15T10:11:00+00:00",
            "2026-12-15T10:11:00.5Z",
            "2026-12-15 10:11:00Z",
            "2026-12-15t10:11:00Z",
            "2026-02-30T10:11:00Z",
            "2026-12-15T24:00:00Z",
            "2026-12-15T10:11:60Z",
            "+10000-12-15T10:11:00Z",
            "-0001-12-15T10:11:00Z",
            "26-12-15T10:11:00Z",
        ] {
            assert!(!is_canonical(text), "{text:?} was accepted");
        }
    }
}
