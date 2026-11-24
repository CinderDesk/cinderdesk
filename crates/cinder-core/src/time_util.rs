use crate::CoreError;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// Storage-representable UTC timestamp range (`time::OffsetDateTime` full 4-digit signed year
/// range `-9999-01-01T00:00:00Z` through `9999-12-31T23:59:59.999999999Z`).
pub const MIN_SUPPORTED_UNIX_MS: i64 = -377_705_116_800_000;
pub const MAX_SUPPORTED_UNIX_MS: i64 = 253_402_300_799_999;

/// RFC 3339 wire-outputtable UTC timestamp range (`0000-01-01T00:00:00Z` through
/// `9999-12-31T23:59:59.999999999Z`). Negative years (e.g. historical BC dates representable
/// in PostgreSQL `TIMESTAMPTZ` or `OffsetDateTime`) are explicitly rejected by RFC 3339 formatters.
pub const MIN_RFC3339_UNIX_MS: i64 = -62_167_219_200_000;
pub const MAX_RFC3339_UNIX_MS: i64 = MAX_SUPPORTED_UNIX_MS;

/// Formats an [`OffsetDateTime`] as an RFC 3339 UTC timestamp string (e.g. `"2026-11-24T01:23:45.678Z"`),
/// returning a diagnostic error if normalizing to UTC overflows or falls outside the RFC 3339
/// non-negative 4-digit year range (`0000..=9999`).
pub fn try_format_rfc3339(dt: OffsetDateTime) -> Result<String, CoreError> {
    let utc = dt.checked_to_offset(UtcOffset::UTC).ok_or_else(|| {
        CoreError::Validation(format!(
            "timestamp {dt} overflows supported UTC year range (-9999..=9999)"
        ))
    })?;
    if !(0..=9999).contains(&utc.year()) {
        return Err(CoreError::Validation(format!(
            "timestamp year {} is outside RFC 3339 representable range (0000..=9999)",
            utc.year()
        )));
    }
    utc.format(&Rfc3339)
        .map_err(|err| CoreError::Validation(format!("failed to format RFC 3339 timestamp: {err}")))
}

/// Formats a server-generated [`OffsetDateTime`] (e.g. `OffsetDateTime::now_utc()`) as an RFC 3339
/// UTC string. For database-loaded or untrusted historical timestamps, callers MUST use
/// [`try_format_rfc3339`] so unformattable years fail explicitly instead of falling back.
#[must_use]
pub fn format_rfc3339(dt: OffsetDateTime) -> String {
    try_format_rfc3339(dt)
        .or_else(|_| OffsetDateTime::now_utc().format(&Rfc3339))
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Parses an RFC 3339 timestamp string into a UTC [`OffsetDateTime`] using checked offset
/// conversion so out-of-range offsets (e.g. `9999-12-31T23:59:59-01:00`) return an explicit error
/// instead of panicking.
pub fn parse_rfc3339(raw: &str) -> Result<OffsetDateTime, CoreError> {
    let parsed = OffsetDateTime::parse(raw, &Rfc3339).map_err(|err| {
        CoreError::Validation(format!("invalid RFC 3339 timestamp '{raw}': {err}"))
    })?;
    parsed.checked_to_offset(UtcOffset::UTC).ok_or_else(|| {
        CoreError::Validation(format!(
            "RFC 3339 timestamp '{raw}' overflows supported UTC year range (-9999..=9999)"
        ))
    })
}

/// Converts an [`OffsetDateTime`] to UTC epoch milliseconds with explicit bounds checking.
pub fn try_to_unix_timestamp_millis(dt: OffsetDateTime) -> Result<i64, CoreError> {
    let nanos = dt.unix_timestamp_nanos();
    let ms = i64::try_from(nanos.div_euclid(1_000_000)).map_err(|_| {
        CoreError::Validation(format!(
            "timestamp {dt} overflows i64 UTC epoch milliseconds"
        ))
    })?;
    if !(MIN_SUPPORTED_UNIX_MS..=MAX_SUPPORTED_UNIX_MS).contains(&ms) {
        return Err(CoreError::Validation(format!(
            "timestamp {ms} ms is outside supported UTC range ({MIN_SUPPORTED_UNIX_MS}..={MAX_SUPPORTED_UNIX_MS})"
        )));
    }
    Ok(ms)
}

/// Converts an [`OffsetDateTime`] to UTC epoch milliseconds (matching the SQLite `INTEGER` contract).
#[must_use]
pub fn to_unix_timestamp_millis(dt: OffsetDateTime) -> i64 {
    let nanos = dt.unix_timestamp_nanos();
    i64::try_from(nanos.div_euclid(1_000_000)).unwrap_or(if nanos < 0 {
        i64::MIN
    } else {
        i64::MAX
    })
}

/// Decodes UTC epoch milliseconds into a UTC [`OffsetDateTime`] with explicit bounds checking.
/// Returns a diagnostic error for out-of-range values instead of silently returning 1970.
pub fn try_from_unix_timestamp_millis(ms: i64) -> Result<OffsetDateTime, CoreError> {
    if !(MIN_SUPPORTED_UNIX_MS..=MAX_SUPPORTED_UNIX_MS).contains(&ms) {
        return Err(CoreError::Validation(format!(
            "epoch millisecond value {ms} is outside supported UTC range ({MIN_SUPPORTED_UNIX_MS}..={MAX_SUPPORTED_UNIX_MS})"
        )));
    }
    let nanos = i128::from(ms).checked_mul(1_000_000).ok_or_else(|| {
        CoreError::Validation(format!("epoch millisecond value {ms} overflows i128"))
    })?;
    OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|err| {
        CoreError::Validation(format!("invalid epoch millisecond value {ms}: {err}"))
    })
}

/// Decodes UTC epoch milliseconds into a UTC [`OffsetDateTime`], preserving sub-second millisecond precision.
/// Note: callers that must reject out-of-range database rows should use [`try_from_unix_timestamp_millis`].
#[must_use]
pub fn from_unix_timestamp_millis(ms: i64) -> OffsetDateTime {
    try_from_unix_timestamp_millis(ms).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_offset_and_pre_epoch_milliseconds_roundtrip_same_instant() {
        // Regular UTC with sub-second milliseconds
        let dt = parse_rfc3339("2026-11-21T08:15:30.789Z").unwrap();
        let ms = try_to_unix_timestamp_millis(dt).unwrap();
        let decoded = try_from_unix_timestamp_millis(ms).unwrap();
        assert_eq!(try_to_unix_timestamp_millis(decoded).unwrap(), ms);
        assert_eq!(
            try_format_rfc3339(decoded).unwrap(),
            "2026-11-21T08:15:30.789Z"
        );

        // Non-UTC offset represents the exact same UTC instant
        let with_offset = parse_rfc3339("2026-11-21T16:15:30.789+08:00").unwrap();
        assert_eq!(with_offset, dt);
        assert_eq!(try_to_unix_timestamp_millis(with_offset).unwrap(), ms);
        assert_eq!(
            try_format_rfc3339(with_offset).unwrap(),
            "2026-11-21T08:15:30.789Z"
        );

        // Pre-epoch negative milliseconds (including sub-second negative rounding via div_euclid!)
        let pre_epoch = parse_rfc3339("1969-12-31T23:59:59.250Z").unwrap();
        let pre_ms = try_to_unix_timestamp_millis(pre_epoch).unwrap();
        assert_eq!(pre_ms, -750);
        let pre_decoded = try_from_unix_timestamp_millis(pre_ms).unwrap();
        assert_eq!(pre_decoded, pre_epoch);
        assert_eq!(
            try_format_rfc3339(pre_decoded).unwrap(),
            "1969-12-31T23:59:59.25Z"
        );
    }

    #[test]
    fn out_of_range_rfc3339_and_epoch_millis_fail_cleanly_without_panic_or_1970() {
        // Year 9999 with negative offset pushes UTC into year 10000 -> MUST return Err, never panic!
        let err_hi = parse_rfc3339("9999-12-31T23:59:59-01:00").unwrap_err();
        assert!(
            err_hi
                .to_string()
                .contains("overflows supported UTC year range")
        );

        // Year -9999 / invalid syntax -> Err, never panic
        assert!(parse_rfc3339("10000-01-01T00:00:00Z").is_err());

        // Out-of-range epoch milliseconds -> diagnostic Err (never silently 1970!)
        assert!(try_from_unix_timestamp_millis(MAX_SUPPORTED_UNIX_MS + 1).is_err());
        assert!(try_from_unix_timestamp_millis(MIN_SUPPORTED_UNIX_MS - 1).is_err());
        assert!(try_from_unix_timestamp_millis(i64::MAX).is_err());
        assert!(try_from_unix_timestamp_millis(i64::MIN).is_err());

        // Exact boundary endpoints succeed cleanly
        let min_dt = try_from_unix_timestamp_millis(MIN_SUPPORTED_UNIX_MS).unwrap();
        let max_dt = try_from_unix_timestamp_millis(MAX_SUPPORTED_UNIX_MS).unwrap();
        assert_eq!(
            try_to_unix_timestamp_millis(min_dt).unwrap(),
            MIN_SUPPORTED_UNIX_MS
        );
        assert_eq!(
            try_to_unix_timestamp_millis(max_dt).unwrap(),
            MAX_SUPPORTED_UNIX_MS
        );

        // Distinguish storage-representable negative years (-9999..=-1) vs RFC 3339 (0000..=9999)
        let neg_year_dt = try_from_unix_timestamp_millis(MIN_RFC3339_UNIX_MS - 1).unwrap();
        assert!(neg_year_dt.year() < 0);
        let neg_err = try_format_rfc3339(neg_year_dt).unwrap_err();
        assert!(
            neg_err
                .to_string()
                .contains("outside RFC 3339 representable range")
        );

        let rfc_min_dt = try_from_unix_timestamp_millis(MIN_RFC3339_UNIX_MS).unwrap();
        assert_eq!(
            try_format_rfc3339(rfc_min_dt).unwrap(),
            "0000-01-01T00:00:00Z"
        );
        assert_eq!(
            try_format_rfc3339(max_dt).unwrap(),
            "9999-12-31T23:59:59.999Z"
        );
    }
}
