use std::cell::Cell;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

pub type AppLoggerCallback = Arc<dyn Fn(&str) + Send + Sync>;

static APP_LOGGER: std::sync::LazyLock<Mutex<Option<AppLoggerCallback>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));

pub struct AppLoggerLayer;

impl<S> Layer<S> for AppLoggerLayer
where
    S: Subscriber,
    S: for<'lookup> LookupSpan<'lookup>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let payload = tracing_event_json(event);
        forward_to_app_logger(&payload);
    }
}

pub fn set_app_logger_callback(logger: Option<AppLoggerCallback>) {
    let Ok(mut slot) = APP_LOGGER.lock() else {
        return;
    };
    *slot = logger;
}

thread_local! {
    static FORWARDING: Cell<bool> = const { Cell::new(false) };
}

/// Clears the per-thread forwarding flag even if the callback panics.
struct ForwardingGuard;

impl ForwardingGuard {
    fn enter() -> Option<Self> {
        // `then`, not `then_some`: a discarded guard would clear the flag.
        (!FORWARDING.replace(true)).then(|| Self)
    }
}

impl Drop for ForwardingGuard {
    fn drop(&mut self) {
        FORWARDING.set(false);
    }
}

fn forward_to_app_logger(payload: &str) {
    // Events emitted by the callback itself, such as its own failure report,
    // must not be forwarded again or a failing logger recurses without bound.
    let Some(_forwarding) = ForwardingGuard::enter() else {
        return;
    };
    let logger = {
        let Ok(slot) = APP_LOGGER.lock() else {
            return;
        };
        slot.clone()
    };

    let Some(logger) = logger else {
        return;
    };
    logger(payload);
}

#[must_use]
pub fn tracing_event_json(event: &Event<'_>) -> String {
    let metadata = event.metadata();
    let mut visitor = JsonFieldVisitor::default();
    event.record(&mut visitor);

    let message = visitor
        .fields
        .remove("message")
        .and_then(|value| value.as_str().map(ToOwned::to_owned));

    log_event_json(
        metadata.level().as_str(),
        metadata.target(),
        message.unwrap_or_default(),
        visitor.fields,
    )
}

#[must_use]
#[allow(clippy::needless_pass_by_value)] // Public logging boundary accepts owned event data.
pub fn log_event_json(
    level: &str,
    target: &str,
    message: String,
    fields: Map<String, Value>,
) -> String {
    let fields = redact_fields(fields);
    let message = redact_text_secrets(&message);
    serde_json::to_string(&json!({
        "level": level,
        "target": target,
        "message": message,
        "fields": fields,
    }))
    .unwrap_or_else(|_| {
        r#"{"level":"ERROR","target":"rusted_mail::app_logger","message":"failed to serialize tracing event","fields":{}}"#
            .to_string()
    })
}

fn redact_fields(fields: Map<String, Value>) -> Map<String, Value> {
    fields
        .into_iter()
        .map(|(key, value)| {
            if is_sensitive_field(&key) {
                (key, Value::String("[REDACTED]".to_string()))
            } else {
                (key, redact_value(value))
            }
        })
        .collect()
}

fn redact_value(value: Value) -> Value {
    match value {
        Value::Object(fields) => Value::Object(redact_fields(fields)),
        Value::Array(values) => Value::Array(values.into_iter().map(redact_value).collect()),
        Value::String(value) => Value::String(redact_text_secrets(&value)),
        other => other,
    }
}

fn is_sensitive_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("api-key")
        || lower.contains("private_key")
        || lower.contains("privatekey")
        || lower.contains("private-key")
        || lower.contains("credential")
        || lower.contains("authorization")
        || lower.contains("base64")
        || lower.contains("cookie")
}

fn redact_text_secrets(value: &str) -> String {
    let redacted = redact_private_key_blocks(&redact_auth_scheme_tokens(
        &redact_auth_scheme_tokens(value, "bearer"),
        "basic",
    ));
    [
        "authorization",
        "password",
        "secret",
        "token",
        "access_token",
        "accessToken",
        "refresh_token",
        "refreshToken",
        "authToken",
        "api_key",
        "apiKey",
        "api-key",
        "x-api-key",
        "client_secret",
        "clientSecret",
        "session_cookie",
        "sessionCookie",
        "set-cookie",
        "cookie",
        "remoteEncryptionKeyBase64",
        "attachmentBase64",
    ]
    .into_iter()
    .fold(redacted, redact_keyed_secret)
}

fn redact_auth_scheme_tokens(value: &str, scheme: &str) -> String {
    let mut redacted = value.to_string();
    let needle = format!("{scheme} ");
    let mut search_from = 0usize;
    loop {
        let lower = redacted.to_ascii_lowercase();
        let Some(relative) = lower[search_from..].find(&needle) else {
            break;
        };
        let token_start = search_from + relative + needle.len();
        let token_end = redacted[token_start..]
            .find(is_secret_delimiter)
            .map_or(redacted.len(), |offset| token_start + offset);
        if token_end > token_start {
            redacted.replace_range(token_start..token_end, "[REDACTED]");
            search_from = token_start + "[REDACTED]".len();
        } else {
            search_from = token_start;
        }
    }
    redacted
}

fn redact_private_key_blocks(value: &str) -> String {
    let mut redacted = value.to_string();
    let mut search_from = 0usize;
    loop {
        let lower = redacted.to_ascii_lowercase();
        let Some(relative) = lower[search_from..].find("-----begin ") else {
            break;
        };
        let begin_start = search_from + relative;
        let Some(header_end_relative) = lower[begin_start..].find("private key-----") else {
            search_from = begin_start + "-----begin ".len();
            continue;
        };
        let header_end = begin_start + header_end_relative + "private key-----".len();
        let Some(end_relative) = lower[header_end..].find("-----end ") else {
            redacted.replace_range(begin_start..redacted.len(), "[REDACTED_PRIVATE_KEY]");
            break;
        };
        let end_start = header_end + end_relative;
        let Some(end_marker_relative) = lower[end_start..].find("private key-----") else {
            redacted.replace_range(begin_start..redacted.len(), "[REDACTED_PRIVATE_KEY]");
            break;
        };
        let end_marker_end = end_start + end_marker_relative + "private key-----".len();
        redacted.replace_range(begin_start..end_marker_end, "[REDACTED_PRIVATE_KEY]");
        search_from = begin_start + "[REDACTED_PRIVATE_KEY]".len();
    }
    redacted
}

fn redact_keyed_secret(value: String, key: &str) -> String {
    let mut redacted = value;
    let key_lower = key.to_ascii_lowercase();
    let mut search_from = 0usize;
    loop {
        let lower = redacted.to_ascii_lowercase();
        let Some(relative) = lower[search_from..].find(&key_lower) else {
            break;
        };
        let key_start = search_from + relative;
        let key_end = key_start + key_lower.len();
        if !is_key_boundary(&redacted, key_start, key_end) {
            search_from = key_end;
            continue;
        }
        let Some((value_start, value_end)) = keyed_secret_value_range(&redacted, key_end) else {
            search_from = key_end;
            continue;
        };
        if value_end > value_start {
            redacted.replace_range(value_start..value_end, "[REDACTED]");
            search_from = value_start + "[REDACTED]".len();
        } else {
            search_from = value_end;
        }
    }
    redacted
}

fn is_key_boundary(value: &str, start: usize, end: usize) -> bool {
    let before = start
        .checked_sub(1)
        .and_then(|index| value.as_bytes().get(index))
        .copied();
    let after = value.as_bytes().get(end).copied();
    !before.is_some_and(is_identifier_byte) && !after.is_some_and(is_identifier_byte)
}

fn keyed_secret_value_range(value: &str, key_end: usize) -> Option<(usize, usize)> {
    let bytes = value.as_bytes();
    let mut index = skip_ascii_whitespace(bytes, key_end);
    if matches!(bytes.get(index), Some(b'"' | b'\'')) {
        index += 1;
        index = skip_ascii_whitespace(bytes, index);
    }
    if !matches!(bytes.get(index), Some(b'=' | b':')) {
        return None;
    }
    index += 1;
    index = skip_ascii_whitespace(bytes, index);
    let quote = match bytes.get(index) {
        Some(b'"' | b'\'') => {
            let quote = bytes[index];
            index += 1;
            Some(quote)
        }
        _ => None,
    };
    let start = index;
    let end = if let Some(quote) = quote {
        bytes[start..]
            .iter()
            .position(|byte| *byte == quote)
            .map_or(value.len(), |offset| start + offset)
    } else {
        bytes[start..]
            .iter()
            .position(|byte| is_secret_delimiter(char::from(*byte)))
            .map_or(value.len(), |offset| start + offset)
    };
    Some((start, end))
}

fn skip_ascii_whitespace(bytes: &[u8], mut index: usize) -> usize {
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    index
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn is_secret_delimiter(ch: char) -> bool {
    ch.is_ascii_whitespace()
        || matches!(
            ch,
            '"' | '\'' | ',' | ';' | '&' | ')' | '(' | ']' | '[' | '}' | '{' | '<' | '>'
        )
}

#[derive(Default)]
struct JsonFieldVisitor {
    fields: Map<String, Value>,
}

impl JsonFieldVisitor {
    fn insert(&mut self, field: &Field, value: Value) {
        self.fields.insert(field.name().to_string(), value);
    }
}

impl Visit for JsonFieldVisitor {
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, Value::Bool(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, Value::Number(value.into()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, Value::Number(value.into()));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, Value::String(value.to_string()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.insert(field, Value::String(format!("{value:?}")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing_subscriber::prelude::*;

    #[test]
    fn events_emitted_by_the_callback_are_not_forwarded_again() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let _guard = crate::test_support::global_state_test_guard();
        // Bounded so that a regression fails the assertion instead of
        // overflowing the stack.
        set_app_logger_callback(Some(Arc::new(|_| {
            if CALLS.fetch_add(1, Ordering::SeqCst) < 10 {
                forward_to_app_logger("callback failed");
                forward_to_app_logger("second nested event");
            }
        })));

        let subscriber = tracing_subscriber::registry().with(AppLoggerLayer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("first");
            assert_eq!(CALLS.load(Ordering::SeqCst), 1);
            tracing::error!("second");
        });
        set_app_logger_callback(None);

        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    }
}
