// SPDX-License-Identifier: Apache-2.0
//! RFC 3339 UTC timestamps with whole seconds, the only form manifests and audit rows use.

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, PrimitiveDateTime};

use crate::EntityId;

/// Length of `YYYY-MM-DDTHH:MM:SSZ`.
const LEN: usize = 20;

/// The current time as `YYYY-MM-DDTHH:MM:SSZ`.
#[must_use]
pub fn now_rfc3339() -> String {
    whole_seconds(OffsetDateTime::now_utc())
}

/// When `id` was made, as `YYYY-MM-DDTHH:MM:SSZ`: every generated id begins with its time. `None`
/// for an id that carries no time.
#[must_use]
pub fn made_at(id: &EntityId) -> Option<String> {
    let (seconds, _) = id.uuid().get_timestamp()?.to_unix();
    let at = OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()?;
    Some(whole_seconds(at))
}

fn whole_seconds(at: OffsetDateTime) -> String {
    let whole = at.replace_nanosecond(0).unwrap_or(at);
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
    fn an_id_tells_when_it_was_made() {
        let before = now_rfc3339();
        let made = made_at(&EntityId::generate(crate::IdKind::Repo)).unwrap();
        assert!((before..=now_rfc3339()).contains(&made), "{made}");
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
