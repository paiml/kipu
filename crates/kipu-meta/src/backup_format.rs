// SPDX-License-Identifier: Apache-2.0
//! The lines of a backup: one JSON object per line, cell values, bounded reading and base64.

use base64::prelude::{Engine, BASE64_STANDARD as STANDARD};
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::backup_tables::ColumnType;
use crate::BackupError;

/// Longest line that is read. A row holds one record; anything longer is not a backup.
pub(crate) const MAX_LINE: usize = 64 * 1024 * 1024;

/// One value of a column, as it is bound to a statement or read from a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cell {
    /// A text column; `None` is NULL.
    Text(Option<String>),
    /// An integer column; `None` is NULL.
    Integer(Option<i64>),
    /// A bytes column; `None` is NULL.
    Bytes(Option<Vec<u8>>),
}

impl Cell {
    /// The NULL value of a column of this type.
    pub(crate) fn null(kind: ColumnType) -> Self {
        match kind {
            ColumnType::Text => Self::Text(None),
            ColumnType::Integer => Self::Integer(None),
            ColumnType::Bytes => Self::Bytes(None),
        }
    }

    /// The value as a JSON value of the backup line.
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Self::Text(Some(text)) => Value::String(text.clone()),
            Self::Integer(Some(number)) => Value::from(*number),
            Self::Bytes(Some(data)) => Value::String(base64_encode(data)),
            Self::Text(None) | Self::Integer(None) | Self::Bytes(None) => Value::Null,
        }
    }

    /// Reads a JSON value of a column of this type. `None` when the value has another type or
    /// does not fit it. The value itself is never reported.
    pub(crate) fn from_json(kind: ColumnType, value: Value) -> Option<Self> {
        match (kind, value) {
            (_, Value::Null) => Some(Self::null(kind)),
            (ColumnType::Text, Value::String(text)) => Some(Self::Text(Some(text))),
            (ColumnType::Integer, number) => number.as_i64().map(|n| Self::Integer(Some(n))),
            (ColumnType::Bytes, Value::String(text)) => {
                base64_decode(&text).map(|data| Self::Bytes(Some(data)))
            }
            _ => None,
        }
    }
}

/// Serializes `value` as one line, ending in a newline. A line that a restore would refuse is
/// refused here.
pub(crate) fn encode_line<T: Serialize>(value: &T) -> Result<Vec<u8>, BackupError> {
    let mut line = serde_json::to_vec(value)
        .map_err(|_| BackupError::Malformed("a line cannot be written".into()))?;
    line.push(b'\n');
    if line.len() > MAX_LINE {
        return Err(BackupError::Malformed(
            "a record is too large for a backup line of 64 MiB".into(),
        ));
    }
    Ok(line)
}

/// Reads the next line into `line`, newline included. Returns `false` at the end of the input.
///
/// Every line must end in a newline: a last line without one is a truncated backup.
pub(crate) async fn read_line(
    input: &mut (dyn AsyncBufRead + Send + Unpin),
    line: &mut Vec<u8>,
) -> Result<bool, BackupError> {
    line.clear();
    let mut bounded = input.take(MAX_LINE as u64 + 1);
    let read = bounded.read_until(b'\n', line).await?;
    if read > MAX_LINE {
        return Err(BackupError::Malformed(
            "a line is longer than 64 MiB".into(),
        ));
    }
    if read > 0 && !line.ends_with(b"\n") {
        return Err(BackupError::Malformed(
            "the backup ends in the middle of a line".into(),
        ));
    }
    Ok(read > 0)
}

/// Standard base64 with padding.
pub(crate) fn base64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// The bytes of standard base64 with padding. `None` for any text that is not exactly that.
pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_standard_alphabet() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").as_deref(), Some(&b"foobar"[..]));
        assert_eq!(base64_decode("Zg==").as_deref(), Some(&b"f"[..]));
    }

    #[test]
    fn base64_refuses_what_is_not_base64() {
        for text in ["Zg=", "Zg==Zg==", "Z===", "Zm9*", "Zg=A", "Zm9", "Zm=v"] {
            assert_eq!(base64_decode(text), None, "{text}");
        }
    }

    #[test]
    fn cells_check_their_json_type() {
        assert_eq!(
            Cell::from_json(ColumnType::Integer, Value::from(3)),
            Some(Cell::Integer(Some(3)))
        );
        assert_eq!(Cell::from_json(ColumnType::Integer, Value::from("3")), None);
        assert_eq!(Cell::from_json(ColumnType::Text, Value::from(3)), None);
        assert_eq!(
            Cell::from_json(ColumnType::Text, Value::Null),
            Some(Cell::Text(None))
        );
        assert_eq!(Cell::from_json(ColumnType::Bytes, Value::from("!!")), None);
    }
}
