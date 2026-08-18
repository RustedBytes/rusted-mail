use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, Once};

use serde::Serialize;
use serde_json::json;
use tokio::runtime::{Builder, Runtime};
use tracing::debug;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::reload;

use crate::app_logger::AppLoggerLayer;
use crate::error::MailJniError;
use crate::request_limits::{LimitedJsonError, serialize_json_limited};

pub static RUNTIME: std::sync::LazyLock<Runtime> = std::sync::LazyLock::new(|| {
    Builder::new_multi_thread()
        .enable_all()
        .thread_name("rusted-mail")
        .build()
        .expect("rusted-mail tokio runtime")
});

static INIT_TRACING: Once = Once::new();
static TRACING_FILTER_RELOAD: std::sync::LazyLock<
    Mutex<Option<reload::Handle<EnvFilter, tracing_subscriber::Registry>>>,
> = std::sync::LazyLock::new(|| Mutex::new(None));

pub fn init_tracing(level: Option<&str>) {
    INIT_TRACING.call_once(|| {
        let filter = initial_filter(level);
        let env_filter = env_filter(&filter);
        let (filter_layer, reload_handle) = reload::Layer::new(env_filter);
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_thread_names(true)
            .compact();
        let result = tracing_subscriber::registry()
            .with(filter_layer)
            .with(fmt_layer)
            .with(AppLoggerLayer)
            .try_init();

        if result.is_ok() {
            if let Ok(mut handle) = TRACING_FILTER_RELOAD.lock() {
                *handle = Some(reload_handle);
            }
            debug!(filter = %filter, "tracing initialized");
        }
    });
}

pub fn set_tracing_level(level: Option<&str>) {
    init_tracing(level);
    let filter = level.map_or_else(|| "rusted_mail=info".to_string(), normalize_filter);
    let Ok(handle) = TRACING_FILTER_RELOAD.lock() else {
        return;
    };
    let Some(handle) = handle.as_ref() else {
        return;
    };
    if handle.reload(env_filter(&filter)).is_ok() {
        debug!(filter = %filter, "tracing filter updated");
    }
}

fn initial_filter(level: Option<&str>) -> String {
    level
        .map(normalize_filter)
        .or_else(|| std::env::var("RUST_LOG").ok())
        .unwrap_or_else(|| "rusted_mail=info".to_string())
}

fn env_filter(filter: &str) -> EnvFilter {
    EnvFilter::try_new(filter).unwrap_or_else(|_| EnvFilter::new("rusted_mail=info"))
}

#[must_use]
pub fn normalize_filter(value: &str) -> String {
    let trimmed = value.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "trace" | "debug" | "info" | "warn" | "error" | "off" => {
            format!("rusted_mail={trimmed}")
        }
        _ => trimmed.to_string(),
    }
}

pub fn success_envelope<T: Serialize>(value: T) -> String {
    #[derive(Serialize)]
    struct SuccessEnvelope<T> {
        ok: bool,
        value: T,
    }

    let envelope = SuccessEnvelope { ok: true, value };
    match serialize_json_limited(&envelope) {
        Ok(payload) => payload,
        Err(LimitedJsonError::Exceeded { max }) => {
            fallback_error_envelope(&format!("response exceeded maxResponseBytes {max}"))
        }
        Err(LimitedJsonError::Serialize(error)) => {
            fallback_error_envelope(&format!("failed to serialize response: {error}"))
        }
        Err(LimitedJsonError::Utf8(error)) => {
            fallback_error_envelope(&format!("failed to encode response: {error}"))
        }
    }
}

#[must_use]
pub fn error_envelope(error: MailJniError) -> String {
    serde_json::to_string(&json!({ "ok": false, "error": error.public() }))
        .unwrap_or_else(|_| fallback_error_envelope("failed to serialize error envelope"))
}

fn fallback_error_envelope(message: &str) -> String {
    json!({
        "ok": false,
        "error": {
            "code": "INTERNAL",
            "message": format!("internal error: {message}"),
        }
    })
    .to_string()
}

pub fn next_positive_id(counter: &AtomicI64) -> i64 {
    loop {
        let current = counter.load(Ordering::Relaxed);
        let id = if current > 0 { current } else { 1 };
        let next = if id == i64::MAX { 1 } else { id + 1 };
        if counter
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return id;
        }
    }
}

pub fn next_random_positive_id(
    fallback_counter: &AtomicI64,
    contains: impl Fn(i64) -> bool,
) -> i64 {
    for _ in 0..128 {
        let id = random_positive_id().unwrap_or_else(|| next_positive_id(fallback_counter));
        if !contains(id) {
            return id;
        }
    }
    loop {
        let id = next_positive_id(fallback_counter);
        if !contains(id) {
            return id;
        }
    }
}

fn random_positive_id() -> Option<i64> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).ok()?;
    let id = (u64::from_ne_bytes(bytes) & i64::MAX.cast_unsigned()).cast_signed();
    (id > 0).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicI64;

    #[test]
    fn normalize_filter_maps_plain_levels_to_crate_target() {
        assert_eq!(normalize_filter("debug"), "rusted_mail=debug");
        assert_eq!(normalize_filter(" WARN "), "rusted_mail=WARN");
        assert_eq!(
            normalize_filter("mail_jni::mail=trace"),
            "mail_jni::mail=trace"
        );
    }

    #[test]
    fn fallback_error_envelope_is_stable_json() {
        let envelope = fallback_error_envelope("test failure");
        let parsed: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "INTERNAL");
        assert_eq!(parsed["error"]["message"], "internal error: test failure");
    }

    #[test]
    fn next_positive_id_wraps_and_recovers_from_bad_values() {
        let counter = AtomicI64::new(i64::MAX);
        assert_eq!(next_positive_id(&counter), i64::MAX);
        assert_eq!(next_positive_id(&counter), 1);

        counter.store(-10, Ordering::Relaxed);
        assert_eq!(next_positive_id(&counter), 1);
        assert_eq!(next_positive_id(&counter), 2);
    }

    #[test]
    fn random_positive_id_generation_returns_positive_non_colliding_value() {
        let fallback = AtomicI64::new(1);
        let rejected_once = std::sync::atomic::AtomicBool::new(false);
        let id =
            next_random_positive_id(&fallback, |_| !rejected_once.swap(true, Ordering::Relaxed));
        assert!(id > 0);
    }
}
