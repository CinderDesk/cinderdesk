use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Formats an [`OffsetDateTime`] as an RFC 3339 UTC timestamp string (e.g. `"2026-11-24T01:23:45.678Z"`).
#[must_use]
pub fn format_rfc3339(dt: OffsetDateTime) -> String {
    dt.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Parses an RFC 3339 timestamp string into a UTC [`OffsetDateTime`].
pub fn parse_rfc3339(raw: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(raw, &Rfc3339).map(|dt| dt.to_offset(time::UtcOffset::UTC))
}

/// Converts an [`OffsetDateTime`] to UTC epoch milliseconds (matching the SQLite `INTEGER` contract).
#[must_use]
pub fn to_unix_timestamp_millis(dt: OffsetDateTime) -> i64 {
    let nanos = dt.unix_timestamp_nanos();
    i64::try_from(nanos.div_euclid(1_000_000)).unwrap_or(0)
}

/// Decodes UTC epoch milliseconds into a UTC [`OffsetDateTime`], preserving sub-second millisecond precision.
#[must_use]
pub fn from_unix_timestamp_millis(ms: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_and_millisecond_roundtrip_preserve_subsecond_precision() {
        let dt = parse_rfc3339("2026-11-21T08:15:30.789Z").unwrap();
        let ms = to_unix_timestamp_millis(dt);
        let decoded = from_unix_timestamp_millis(ms);
        assert_eq!(to_unix_timestamp_millis(decoded), ms);
        assert_eq!(format_rfc3339(decoded), "2026-11-21T08:15:30.789Z");
    }
}
