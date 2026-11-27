use crate::error::StoreError;
use crate::models::{
    AuditExportFormat, AuditExportResult, ConnectionAuditRecord, FileAuditRecord,
    SecurityAuditRecord,
};
use serde::Serialize;
use serde_json::Value;
use std::io::{self, Write};

/// Internal sentinel error for quota-enforcing streaming writes (F14).
#[derive(Debug)]
struct QuotaExceeded;

impl std::fmt::Display for QuotaExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("audit export byte quota exceeded")
    }
}

impl std::error::Error for QuotaExceeded {}

fn is_quota_exceeded(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|e| e.downcast_ref::<QuotaExceeded>())
        .is_some()
}

/// Streaming `io::Write` sink backed directly by the output buffer that aborts immediately
/// BEFORE writing any chunk that would exceed `limit` (F14: zero whole-row pre-allocation).
struct QuotaWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
}

impl Write for QuotaWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(io::Error::other(QuotaExceeded));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Zero-allocation first pass over a JSON `Value` to determine RFC 4180 quoting and
/// spreadsheet formula-prefix requirements while aborting early if its serialized length
/// exceeds the remaining byte budget.
struct CsvJsonProbe {
    remaining_limit: usize,
    written: usize,
    first_byte: Option<u8>,
    needs_quote: bool,
}

impl Write for CsvJsonProbe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(data.len());
        if next > self.remaining_limit {
            return Err(io::Error::other(QuotaExceeded));
        }
        self.written = next;
        for &b in data {
            if self.first_byte.is_none() {
                self.first_byte = Some(b);
            }
            if matches!(b, b',' | b'"' | b'\n' | b'\r') {
                self.needs_quote = true;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Streaming `io::Write` adapter that doubles `"` bytes inside an already-opened CSV quoted cell
/// directly into a `QuotaWriter` without buffering the whole cell in memory.
struct CsvQuotedBodyWriter<'a, 'b> {
    inner: &'a mut QuotaWriter<'b>,
}

impl Write for CsvQuotedBodyWriter<'_, '_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut start = 0;
        for (i, &b) in data.iter().enumerate() {
            if b == b'"' {
                if i > start {
                    self.inner.write_all(&data[start..i])?;
                }
                self.inner.write_all(b"\"\"")?;
                start = i + 1;
            }
        }
        if start < data.len() {
            self.inner.write_all(&data[start..])?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn needs_csv_formula_prefix_byte(b: u8) -> bool {
    matches!(b, b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
}

/// Bounded streaming audit writer enforcing strict byte (`<= 32 MiB`) and row (`<= 50,000`)
/// limits incrementally on every chunk so peak memory stays strictly bounded by `max_bytes`.
pub struct BoundedAuditWriter {
    format: AuditExportFormat,
    max_bytes: usize,
    max_rows: usize,
    buf: Vec<u8>,
    row_count: usize,
}

impl BoundedAuditWriter {
    pub fn new(
        format: AuditExportFormat,
        csv_headers: &[&str],
        max_bytes: usize,
        max_rows: usize,
    ) -> Result<Self, StoreError> {
        let mut writer = Self {
            format,
            max_bytes,
            max_rows,
            buf: Vec::with_capacity(max_bytes.min(64 * 1024)),
            row_count: 0,
        };
        match format {
            AuditExportFormat::Csv => {
                writer.write_csv_line(csv_headers, false)?;
            }
            AuditExportFormat::Json => {
                if max_bytes < 2 {
                    return Err(StoreError::PayloadTooLarge(
                        "audit export exceeded maximum byte limit".to_owned(),
                    ));
                }
                writer.buf.push(b'[');
            }
        }
        Ok(writer)
    }

    fn map_io_err(max_bytes: usize, err: io::Error) -> StoreError {
        if is_quota_exceeded(&err) {
            StoreError::PayloadTooLarge(format!(
                "audit export exceeded maximum size limit ({max_bytes} bytes)"
            ))
        } else {
            StoreError::CorruptData(format!("failed to serialize audit export row: {err}"))
        }
    }

    fn map_json_err(max_bytes: usize, err: serde_json::Error) -> StoreError {
        if err.is_io() {
            let io_err: io::Error = err.into();
            Self::map_io_err(max_bytes, io_err)
        } else {
            StoreError::CorruptData(format!("failed to serialize audit export row: {err}"))
        }
    }

    pub fn push_csv_row(&mut self, cells: &[&str]) -> Result<(), StoreError> {
        if self.row_count >= self.max_rows {
            return Err(StoreError::PayloadTooLarge(format!(
                "audit export exceeded maximum row limit ({})",
                self.max_rows
            )));
        }
        self.write_csv_line(cells, true)?;
        self.row_count += 1;
        Ok(())
    }

    pub fn push_json_row<T: Serialize>(&mut self, row: &T) -> Result<(), StoreError> {
        if self.row_count >= self.max_rows {
            return Err(StoreError::PayloadTooLarge(format!(
                "audit export exceeded maximum row limit ({})",
                self.max_rows
            )));
        }
        let saved_len = self.buf.len();
        let max_bytes = self.max_bytes;
        // Reserve 1 byte for closing `]`.
        let limit = max_bytes.saturating_sub(1);
        let write_res: Result<(), StoreError> = {
            let mut qw = QuotaWriter {
                buf: &mut self.buf,
                limit,
            };
            if self.row_count > 0
                && let Err(err) = qw.write_all(b",")
            {
                let mapped = Self::map_io_err(max_bytes, err);
                self.buf.truncate(saved_len);
                return Err(mapped);
            }
            serde_json::to_writer(&mut qw, row).map_err(|e| Self::map_json_err(max_bytes, e))
        };
        if let Err(err) = write_res {
            self.buf.truncate(saved_len);
            return Err(err);
        }
        self.row_count += 1;
        Ok(())
    }

    pub fn push_conn_row(&mut self, r: &ConnectionAuditRecord) -> Result<(), StoreError> {
        match self.format {
            AuditExportFormat::Json => self.push_json_row(r),
            AuditExportFormat::Csv => {
                let conn_type = r.conn_type.map(|v| v.to_string()).unwrap_or_default();
                let bytes_tx = r.bytes_tx.map(|v| v.to_string()).unwrap_or_default();
                let bytes_rx = r.bytes_rx.map(|v| v.to_string()).unwrap_or_default();
                let duration_ms = r.duration_ms.map(|v| v.to_string()).unwrap_or_default();
                let opened_at = cinder_core::try_format_rfc3339(r.opened_at)
                    .map_err(|e| StoreError::CorruptData(format!("opened_at: {e}")))?;
                let closed_at = match r.closed_at {
                    Some(dt) => cinder_core::try_format_rfc3339(dt)
                        .map_err(|e| StoreError::CorruptData(format!("closed_at: {e}")))?,
                    None => String::new(),
                };
                self.push_csv_row(&[
                    &r.id,
                    r.conn_id.as_deref().unwrap_or(""),
                    r.session_id.as_deref().unwrap_or(""),
                    &r.source,
                    &conn_type,
                    r.action.as_deref().unwrap_or(""),
                    r.source_peer_id.as_deref().unwrap_or(""),
                    r.source_name.as_deref().unwrap_or(""),
                    r.source_ip.as_deref().unwrap_or(""),
                    &r.target_peer_id,
                    r.actor_display.as_deref().unwrap_or("Anonymous"),
                    r.relay_mode.as_deref().unwrap_or(""),
                    &bytes_tx,
                    &bytes_rx,
                    &opened_at,
                    &closed_at,
                    &duration_ms,
                ])
            }
        }
    }

    pub fn push_file_row(&mut self, r: &FileAuditRecord) -> Result<(), StoreError> {
        match self.format {
            AuditExportFormat::Json => self.push_json_row(r),
            AuditExportFormat::Csv => {
                let direction = if r.direction == 0 {
                    "upload"
                } else {
                    "download"
                };
                let is_file = if r.is_file { "true" } else { "false" };
                let created_at = cinder_core::try_format_rfc3339(r.created_at)
                    .map_err(|e| StoreError::CorruptData(format!("created_at: {e}")))?;
                self.push_csv_row(&[
                    &r.id,
                    r.conn_id.as_deref().unwrap_or(""),
                    r.source_peer_id.as_deref().unwrap_or(""),
                    r.source_ip.as_deref().unwrap_or(""),
                    &r.target_peer_id,
                    r.actor_display.as_deref().unwrap_or("Anonymous"),
                    direction,
                    is_file,
                    &r.path,
                    &created_at,
                ])
            }
        }
    }

    pub fn push_security_row(&mut self, r: &SecurityAuditRecord) -> Result<(), StoreError> {
        match self.format {
            AuditExportFormat::Json => self.push_json_row(r),
            AuditExportFormat::Csv => {
                if self.row_count >= self.max_rows {
                    return Err(StoreError::PayloadTooLarge(format!(
                        "audit export exceeded maximum row limit ({})",
                        self.max_rows
                    )));
                }
                let created_at = cinder_core::try_format_rfc3339(r.created_at)
                    .map_err(|e| StoreError::CorruptData(format!("created_at: {e}")))?;
                let saved_len = self.buf.len();
                let max_bytes = self.max_bytes;
                let res: Result<(), StoreError> = (|| {
                    let mut qw = QuotaWriter {
                        buf: &mut self.buf,
                        limit: max_bytes,
                    };
                    let prefix_cells = [
                        r.id.as_str(),
                        r.event_type.as_str(),
                        r.actor_display.as_deref().unwrap_or("Anonymous"),
                        r.actor_ip.as_deref().unwrap_or(""),
                        r.target_type.as_deref().unwrap_or(""),
                        r.target_id.as_deref().unwrap_or(""),
                    ];
                    for (idx, cell) in prefix_cells.iter().enumerate() {
                        if idx > 0 {
                            qw.write_all(b",")
                                .map_err(|e| Self::map_io_err(max_bytes, e))?;
                        }
                        write_csv_cell_io(&mut qw, cell, true)
                            .map_err(|e| Self::map_io_err(max_bytes, e))?;
                    }
                    qw.write_all(b",")
                        .map_err(|e| Self::map_io_err(max_bytes, e))?;
                    if let Some(ref meta_val) = r.metadata_json {
                        Self::write_csv_json_value_cell(max_bytes, &mut qw, meta_val)?;
                    }
                    qw.write_all(b",")
                        .map_err(|e| Self::map_io_err(max_bytes, e))?;
                    write_csv_cell_io(&mut qw, &created_at, true)
                        .map_err(|e| Self::map_io_err(max_bytes, e))?;
                    qw.write_all(b"\r\n")
                        .map_err(|e| Self::map_io_err(max_bytes, e))?;
                    Ok(())
                })();
                if let Err(err) = res {
                    self.buf.truncate(saved_len);
                    return Err(err);
                }
                self.row_count += 1;
                Ok(())
            }
        }
    }

    fn write_csv_json_value_cell(
        max_bytes: usize,
        qw: &mut QuotaWriter<'_>,
        val: &Value,
    ) -> Result<(), StoreError> {
        let remaining = qw.limit.saturating_sub(qw.buf.len());
        let mut probe = CsvJsonProbe {
            remaining_limit: remaining,
            written: 0,
            first_byte: None,
            needs_quote: false,
        };
        serde_json::to_writer(&mut probe, val).map_err(|e| Self::map_json_err(max_bytes, e))?;
        let needs_formula_prefix = probe.first_byte.is_some_and(needs_csv_formula_prefix_byte);
        if probe.needs_quote {
            qw.write_all(b"\"")
                .map_err(|e| Self::map_io_err(max_bytes, e))?;
            if needs_formula_prefix {
                qw.write_all(b"'")
                    .map_err(|e| Self::map_io_err(max_bytes, e))?;
            }
            let mut body_w = CsvQuotedBodyWriter { inner: qw };
            serde_json::to_writer(&mut body_w, val)
                .map_err(|e| Self::map_json_err(max_bytes, e))?;
            qw.write_all(b"\"")
                .map_err(|e| Self::map_io_err(max_bytes, e))?;
        } else {
            if needs_formula_prefix {
                qw.write_all(b"'")
                    .map_err(|e| Self::map_io_err(max_bytes, e))?;
            }
            serde_json::to_writer(qw, val).map_err(|e| Self::map_json_err(max_bytes, e))?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<AuditExportResult, StoreError> {
        if self.format == AuditExportFormat::Json {
            if self.buf.len().saturating_add(1) > self.max_bytes {
                return Err(StoreError::PayloadTooLarge(format!(
                    "audit export exceeded maximum size limit ({} bytes)",
                    self.max_bytes
                )));
            }
            self.buf.push(b']');
        }
        Ok(AuditExportResult {
            body: self.buf,
            row_count: self.row_count,
        })
    }

    fn write_csv_line(&mut self, cells: &[&str], guard_formula: bool) -> Result<(), StoreError> {
        let saved_len = self.buf.len();
        let max_bytes = self.max_bytes;
        let write_res: Result<(), io::Error> = {
            let mut qw = QuotaWriter {
                buf: &mut self.buf,
                limit: max_bytes,
            };
            for (idx, cell) in cells.iter().enumerate() {
                if idx > 0 {
                    qw.write_all(b",")?;
                }
                write_csv_cell_io(&mut qw, cell, guard_formula)?;
            }
            qw.write_all(b"\r\n")
        };
        if let Err(err) = write_res {
            self.buf.truncate(saved_len);
            return Err(Self::map_io_err(max_bytes, err));
        }
        Ok(())
    }
}

fn write_csv_cell_io<W: Write>(out: &mut W, raw: &str, guard_formula: bool) -> io::Result<()> {
    let needs_formula_prefix = guard_formula
        && raw
            .as_bytes()
            .first()
            .copied()
            .is_some_and(needs_csv_formula_prefix_byte);
    let needs_quote = raw.contains([',', '"', '\n', '\r']);
    if needs_quote {
        out.write_all(b"\"")?;
        if needs_formula_prefix {
            out.write_all(b"'")?;
        }
        let bytes = raw.as_bytes();
        let mut start = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'"' {
                if i > start {
                    out.write_all(&bytes[start..i])?;
                }
                out.write_all(b"\"\"")?;
                start = i + 1;
            }
        }
        if start < bytes.len() {
            out.write_all(&bytes[start..])?;
        }
        out.write_all(b"\"")
    } else {
        if needs_formula_prefix {
            out.write_all(b"'")?;
        }
        out.write_all(raw.as_bytes())
    }
}

pub const CONN_CSV_HEADERS: &[&str] = &[
    "id",
    "conn_id",
    "session_id",
    "source",
    "conn_type",
    "action",
    "source_peer_id",
    "source_name",
    "source_ip",
    "target_peer_id",
    "actor",
    "relay_mode",
    "bytes_tx",
    "bytes_rx",
    "opened_at",
    "closed_at",
    "duration_ms",
];

pub const FILE_CSV_HEADERS: &[&str] = &[
    "id",
    "conn_id",
    "source_peer_id",
    "source_ip",
    "target_peer_id",
    "actor",
    "direction",
    "is_file",
    "path",
    "created_at",
];

pub const SECURITY_CSV_HEADERS: &[&str] = &[
    "id",
    "event_type",
    "actor",
    "actor_ip",
    "target_type",
    "target_id",
    "metadata_json",
    "created_at",
];

/// Writes a single RFC 4180 CSV cell with spreadsheet formula-injection neutralization
/// (leading `=`, `+`, `-`, `@`, `\t`, `\r` prefixed with `'`).
pub fn write_csv_cell(out: &mut String, raw: &str, guard_formula: bool) {
    let needs_formula_prefix = guard_formula
        && raw
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'));
    let needs_quote = raw.contains([',', '"', '\n', '\r']);
    if needs_quote {
        out.push('"');
        if needs_formula_prefix {
            out.push('\'');
        }
        for ch in raw.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
    } else {
        if needs_formula_prefix {
            out.push('\'');
        }
        out.push_str(raw);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escapes_rfc4180_and_neutralizes_formula_prefixes() {
        let mut w =
            BoundedAuditWriter::new(AuditExportFormat::Csv, &["a", "b"], 4096, 100).expect("init");
        w.push_csv_row(&["=CMD('calc')", "hello, \"world\"\nline2"])
            .expect("row1");
        w.push_csv_row(&["+1+1", "-2+3"]).expect("row2");
        w.push_csv_row(&["@SUM(A1)", "\tcmd"]).expect("row3");
        w.push_csv_row(&["\r=EVIL", "safe"]).expect("row4");
        let res = w.finish().expect("finish");
        let text = String::from_utf8(res.body).expect("utf8");
        assert!(text.starts_with("a,b\r\n"));
        assert!(text.contains("'=CMD('calc'),\"hello, \"\"world\"\"\nline2\"\r\n"));
        assert!(text.contains("'+1+1,'-2+3\r\n"));
        assert!(text.contains("'@SUM(A1),'\tcmd\r\n"));
        assert!(text.contains("\"'\r=EVIL\",safe\r\n"));
        assert_eq!(res.row_count, 4);
    }

    #[test]
    fn bounded_writer_enforces_exact_row_and_byte_limits() {
        // Exact row limit succeeds; +1 fails with PayloadTooLarge
        let mut w = BoundedAuditWriter::new(AuditExportFormat::Json, &[], 4096, 2).expect("init");
        w.push_json_row(&serde_json::json!({"i": 1})).expect("r1");
        w.push_json_row(&serde_json::json!({"i": 2})).expect("r2");
        let err = w
            .push_json_row(&serde_json::json!({"i": 3}))
            .expect_err("3rd row must fail");
        assert!(matches!(err, StoreError::PayloadTooLarge(_)));
        let res = w.finish().expect("finish at exact 2 rows");
        assert_eq!(res.row_count, 2);
        assert_eq!(String::from_utf8(res.body).unwrap(), r#"[{"i":1},{"i":2}]"#);

        // Exact byte limit: `[{"i":1}]` is 9 bytes
        let mut w_exact =
            BoundedAuditWriter::new(AuditExportFormat::Json, &[], 9, 10).expect("init");
        w_exact
            .push_json_row(&serde_json::json!({"i": 1}))
            .expect("exact 9 bytes must pass");
        let res = w_exact.finish().expect("finish");
        assert_eq!(res.body.len(), 9);

        // 8 bytes must reject `[{"i":1}]` and roll back partial bytes cleanly
        let mut w_small =
            BoundedAuditWriter::new(AuditExportFormat::Json, &[], 8, 10).expect("init");
        let err = w_small
            .push_json_row(&serde_json::json!({"i": 1}))
            .expect_err("9 bytes in 8-byte cap must fail");
        assert!(matches!(err, StoreError::PayloadTooLarge(_)));
        let empty = w_small.finish().expect("rollback leaves valid empty array");
        assert_eq!(String::from_utf8(empty.body).unwrap(), "[]");
    }

    #[test]
    fn security_csv_streams_metadata_json_with_formula_guard_and_quota() {
        let mut w = BoundedAuditWriter::new(AuditExportFormat::Csv, SECURITY_CSV_HEADERS, 4096, 10)
            .expect("init");
        let rec = SecurityAuditRecord {
            id: "s1".to_owned(),
            event_type: "user.updated".to_owned(),
            actor_user_id: None,
            actor_username: None,
            actor_display: Some("admin".to_owned()),
            actor_ip: Some("127.0.0.1".to_owned()),
            target_type: Some("user".to_owned()),
            target_id: Some("u1".to_owned()),
            metadata_json: Some(serde_json::json!({"k": "v,1", "q": "\"hi\""})),
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        w.push_security_row(&rec).expect("push security row");
        let res = w.finish().expect("finish");
        let text = String::from_utf8(res.body).expect("utf8");
        assert!(text.contains("\"{"));
        assert!(text.contains("\"\"k\"\":\"\"v,1\"\""));

        // Oversized metadata_json must fail fast without exceeding max_bytes
        let mut tiny =
            BoundedAuditWriter::new(AuditExportFormat::Csv, SECURITY_CSV_HEADERS, 128, 10)
                .expect("init tiny");
        let big = SecurityAuditRecord {
            metadata_json: Some(serde_json::json!({"blob": "x".repeat(4096)})),
            ..rec
        };
        let err = tiny
            .push_security_row(&big)
            .expect_err("oversized metadata must hit quota");
        assert!(matches!(err, StoreError::PayloadTooLarge(_)));
        assert!(tiny.buf.len() <= 128);
    }
}
