use serde::Serialize;
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::MailJniError;
use crate::models::{DEFAULT_MAX_REQUEST_BYTES, DEFAULT_MAX_RESPONSE_BYTES};

static MAX_REQUEST_BYTES: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_REQUEST_BYTES);
static MAX_RESPONSE_BYTES: AtomicUsize = AtomicUsize::new(DEFAULT_MAX_RESPONSE_BYTES);

pub fn set_max_request_bytes(value: usize) {
    MAX_REQUEST_BYTES.store(value, Ordering::Relaxed);
}

pub fn set_max_response_bytes(value: usize) {
    MAX_RESPONSE_BYTES.store(value, Ordering::Relaxed);
}

pub fn max_request_bytes() -> usize {
    MAX_REQUEST_BYTES.load(Ordering::Relaxed)
}

pub fn max_response_bytes() -> usize {
    MAX_RESPONSE_BYTES.load(Ordering::Relaxed)
}

pub fn validate_request_string_size(value: &str) -> Result<(), MailJniError> {
    validate_request_byte_size(value.len())
}

pub fn validate_request_byte_size(len: usize) -> Result<(), MailJniError> {
    let max = max_request_bytes();
    if len > max {
        return Err(MailJniError::InvalidRequest(format!(
            "request size {len} exceeds maxRequestBytes {max}"
        )));
    }
    Ok(())
}

pub enum LimitedJsonError {
    Exceeded { max: usize },
    Serialize(serde_json::Error),
    Utf8(std::string::FromUtf8Error),
}

pub fn serialize_json_limited<T: Serialize>(value: &T) -> Result<String, LimitedJsonError> {
    let max = max_response_bytes();
    let mut writer = LimitedJsonWriter::new(max);
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => String::from_utf8(writer.into_inner()).map_err(LimitedJsonError::Utf8),
        Err(_) if writer.exceeded => Err(LimitedJsonError::Exceeded { max }),
        Err(error) => Err(LimitedJsonError::Serialize(error)),
    }
}

struct LimitedJsonWriter {
    bytes: Vec<u8>,
    max: usize,
    exceeded: bool,
}

impl LimitedJsonWriter {
    fn new(max: usize) -> Self {
        Self {
            bytes: Vec::new(),
            max,
            exceeded: false,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for LimitedJsonWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes.len().saturating_add(buf.len()) > self.max {
            self.exceeded = true;
            return Err(io::Error::other("response exceeded maxResponseBytes"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_string_size_limit_rejects_oversized_values() {
        let _guard = crate::test_support::global_state_test_guard();
        let original = max_request_bytes();
        set_max_request_bytes(4);
        assert!(validate_request_string_size("1234").is_ok());
        assert!(matches!(
            validate_request_string_size("12345"),
            Err(MailJniError::InvalidRequest(_))
        ));
        set_max_request_bytes(original);
    }

    #[test]
    fn request_byte_size_limit_rejects_oversized_pre_copy_lengths() {
        let _guard = crate::test_support::global_state_test_guard();
        let original = max_request_bytes();
        set_max_request_bytes(4);
        assert!(validate_request_byte_size(4).is_ok());
        assert!(matches!(
            validate_request_byte_size(5),
            Err(MailJniError::InvalidRequest(_))
        ));
        set_max_request_bytes(original);
    }

    #[test]
    fn limited_json_serializer_rejects_oversized_values_without_returning_payload() {
        let _guard = crate::test_support::global_state_test_guard();
        let original = max_response_bytes();
        set_max_response_bytes(16);
        let error = serialize_json_limited(&serde_json::json!({
            "value": "this response is too large"
        }))
        .unwrap_err();
        assert!(matches!(error, LimitedJsonError::Exceeded { max: 16 }));
        set_max_response_bytes(original);
    }
}
