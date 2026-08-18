//! JNI adapter for [`rusted_mail`].
//!
//! This crate translates Java and Kotlin calls into asynchronous engine
//! operations. It owns the process-wide Tokio runtime, operation cancellation,
//! continuation resumption, JSON response envelopes, and Java callback
//! registration.
//!
//! # Intended use
//!
//! The exported functions follow JNI's `Java_<package>_<class>_<method>` ABI
//! naming convention. They are implementation details of the Android API, not
//! an idiomatic Rust interface, and are therefore omitted from these generated
//! API pages. Rust callers should use the platform-independent
//! [`rusted_mail`] crate; Android builds should use `rusted-mail-android`, which
//! packages these exports as `libmail_jni.so`.
//!
//! # Execution model
//!
//! Each asynchronous request is assigned an operation ID and scheduled on a
//! shared multi-threaded runtime. Completion resumes the supplied Java
//! continuation exactly once with a JSON success or error envelope. A pending
//! operation can be cancelled by its ID; cancellation is cooperative and is
//! reported as `CANCELLED` through the same envelope format.
//!
//! Java objects retained beyond the initiating native call are promoted to JNI
//! global references. Worker threads attach to the JVM only while invoking a
//! callback, which avoids retaining thread-local JNI environments across
//! suspension points.
//!
//! # Cargo features
//!
//! `turso-native-sync`, `crypto-openpgp`, and `crypto-smime` are forwarded
//! directly to the corresponding `rusted-mail` engine features.

#![warn(missing_docs)]
#![warn(rustdoc::broken_intra_doc_links)]

mod exports;

use std::sync::Arc;
use std::sync::atomic::AtomicI64;

use dashmap::DashMap;
use jni::errors::{Error as JniError, Result as JniResult, ThrowRuntimeExAndDefault};
use jni::objects::{Global, JClass, JObject, JString, JValue};
use jni::refs::Reference;
use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str, sys};
use serde::Serialize;
use serde_json::Value;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::oneshot;
use tracing::{debug, error, info, warn};

use rusted_mail::app_logger::{AppLoggerCallback, set_app_logger_callback};
use rusted_mail::error::MailJniError;
use rusted_mail::jmap::{
    jmap_close_session, jmap_create_mailbox, jmap_delete_mailbox, jmap_destroy_email,
    jmap_get_email, jmap_get_mailbox, jmap_import_email, jmap_list_mailboxes, jmap_open_session,
    jmap_query_emails, jmap_refresh_session, jmap_rename_mailbox, jmap_session_info,
    jmap_set_email_keyword, jmap_set_email_keywords, jmap_set_email_mailboxes,
};
use rusted_mail::models::{
    AttachmentChunk, AttachmentData, CopyResult, ImapCapabilities, ImapNamespace, JmapEmail,
    JmapMailbox, JmapOpenSessionResponse, JmapQueryResult, JmapSessionInfo, LocalMailboxState,
    LocalMessageRecord, MailboxChanges, MailboxInfo, MailboxQuota, MailboxStats, MailboxStatus,
    MessageBody, MessageSummary, MessageThread, OfflineOperation, OfflineOperationStatus,
    OfflineReplayResult, OpenSessionResponse, ProviderDiscovery, ProviderPreset, SaveDraftResult,
    SendAndSaveResult, SendResult, SpecialFolders, StoreSyncStats, StoredAccountRecord, SyncResult,
};
use rusted_mail::oauth_provider::{OAuthTokenProvider, set_oauth_token_provider};
use rusted_mail::provider_autodiscovery::autodiscover_provider;
use rusted_mail::provider_presets::provider_preset;
use rusted_mail::request_limits::{validate_request_byte_size, validate_request_string_size};
use rusted_mail::runtime::{
    error_envelope, init_tracing, next_random_positive_id, set_tracing_level, success_envelope,
};
use rusted_mail::session::{
    account_credential, account_delete, account_get, account_list, account_update_credential,
    account_upsert, archive_messages, capabilities, check_smtp_connection, close_session,
    copy_messages, create_mailbox, crypto_trust_anchors_import, crypto_trust_delete,
    crypto_trust_list, crypto_trust_policy_get, crypto_trust_policy_upsert, crypto_trust_upsert,
    delete_mailbox, delete_messages, discover_special_folders, expunge_mailbox, fetch_attachment,
    fetch_attachment_chunk, fetch_message_body, fetch_messages, flag_messages, list_mailboxes,
    list_subscribed_mailboxes, local_delete_message, local_get_mailbox_state, local_get_message,
    local_save_mailbox_state, local_search_messages, local_upsert_messages, mailbox_quota,
    mailbox_stats, mark_read, mark_spam, move_messages, move_to_trash, namespace,
    offline_enqueue_operation, offline_list_operations, offline_replay_queue, open_session,
    rename_mailbox, save_draft, save_forward_draft, save_reply_draft, search_messages,
    select_mailbox, send_and_save, send_forward, send_forward_and_save, send_mail, send_reply,
    send_reply_and_save, set_runtime_config, sorted_search_messages, subscribe_mailbox,
    sync_mailbox, sync_store_checkpoint, sync_store_pull, sync_store_push, thread_messages,
    turso_cloud_request, wait_for_mailbox_changes,
};

type JavaContinuation = Global<JObject<'static>>;

static RUNTIME: std::sync::LazyLock<Runtime> = std::sync::LazyLock::new(|| {
    Builder::new_multi_thread()
        .enable_all()
        .thread_name("rusted-mail-jni")
        .build()
        .expect("rusted-mail-jni tokio runtime")
});
static OPERATIONS: std::sync::LazyLock<DashMap<i64, oneshot::Sender<()>>> =
    std::sync::LazyLock::new(DashMap::new);
static NEXT_OPERATION_ID: AtomicI64 = AtomicI64::new(1);

fn spawn_continuation<T, Fut>(
    operation: &'static str,
    vm: JavaVM,
    continuation: JavaContinuation,
    future: Fut,
) -> i64
where
    T: Serialize + Send + 'static,
    Fut: std::future::Future<Output = Result<T, MailJniError>> + Send + 'static,
{
    let operation_id =
        next_random_positive_id(&NEXT_OPERATION_ID, |id| OPERATIONS.contains_key(&id));
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
    OPERATIONS.insert(operation_id, cancel_tx);
    debug!(operation_id, operation, "operation scheduled");
    RUNTIME.spawn(async move {
        let result = tokio::select! {
            _ = cancel_rx => Err(MailJniError::Cancelled),
            result = future => result,
        };
        OPERATIONS.remove(&operation_id);
        let payload = match result {
            Ok(value) => {
                info!(operation_id, operation, "operation completed");
                success_envelope(value)
            }
            Err(error) => {
                warn!(operation_id, operation, error = %error, "operation failed");
                error_envelope(error)
            }
        };
        if let Err(error) = resume_continuation(&vm, &continuation, &payload) {
            error!(operation_id, operation, error = %error, "failed to resume continuation");
        }
    });
    operation_id
}

fn cancel_operation(operation_id: i64) -> bool {
    if let Some((_, sender)) = OPERATIONS.remove(&operation_id) {
        let _ = sender.send(());
        info!(operation_id, "operation cancellation requested");
        true
    } else {
        debug!(
            operation_id,
            "operation cancellation requested for unknown operation"
        );
        false
    }
}

fn resume_continuation(
    vm: &JavaVM,
    continuation: &JavaContinuation,
    payload: &str,
) -> JniResult<()> {
    vm.attach_current_thread(|env| {
        let response = env.new_string(payload)?;
        env.call_method(
            continuation.as_obj(),
            jni_str!("resumeWith"),
            jni_sig!("(Ljava/lang/Object;)V"),
            &[JValue::Object(response.as_ref())],
        )?;
        Ok(())
    })
}

fn set_app_logger(vm: JavaVM, logger: Option<Global<JObject<'static>>>) {
    let callback = logger.map(|logger| {
        Arc::new(move |payload: &str| {
            let result: JniResult<()> = vm.attach_current_thread(|env| {
                let payload = env.new_string(payload)?;
                env.call_method(
                    logger.as_obj(),
                    jni_str!("onMailJniLog"),
                    jni_sig!("(Ljava/lang/String;)V"),
                    &[JValue::Object(payload.as_ref())],
                )?;
                Ok(())
            });
            if let Err(error) = result {
                error!(error = %error, "failed to forward app log event");
            }
        }) as AppLoggerCallback
    });
    set_app_logger_callback(callback);
}

fn set_jni_oauth_token_provider(vm: JavaVM, provider: Option<Global<JObject<'static>>>) {
    let callback = provider.map(|provider| {
        Arc::new(move |email: &str, username: &str| -> Option<String> {
            let result: JniResult<Option<String>> = vm.attach_current_thread(|env| {
                let email = env.new_string(email)?;
                let username = env.new_string(username)?;
                let token = env
                    .call_method(
                        provider.as_obj(),
                        jni_str!("refreshAccessToken"),
                        jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;"),
                        &[
                            JValue::Object(email.as_ref()),
                            JValue::Object(username.as_ref()),
                        ],
                    )?
                    .l()?;
                if token.is_null() {
                    return Ok(None);
                }
                let token = env.as_cast::<JString>(&token)?;
                Ok(Some(token.try_to_string(env)?))
            });
            match result {
                Ok(token) => token.filter(|token| !token.is_empty()),
                Err(error) => {
                    warn!(error = %error, "OAuth token refresh callback failed");
                    None
                }
            }
        }) as OAuthTokenProvider
    });
    set_oauth_token_provider(callback);
}

#[allow(clippy::needless_pass_by_value)] // JNI exports transfer local-reference wrappers by value.
fn parse_jstring(env: &mut Env<'_>, value: JString<'_>) -> JniResult<String> {
    validate_jstring_pre_copy_size(env, &value)?;
    let value = value.try_to_string(env)?;
    if let Err(error) = validate_request_string_size(&value) {
        let _ = error;
        env.throw_new(
            jni_str!("java/lang/IllegalArgumentException"),
            jni_str!("request exceeds maxRequestBytes"),
        )?;
        return Err(JniError::JavaException);
    }
    Ok(value)
}

fn validate_jstring_pre_copy_size(env: &mut Env<'_>, value: &JString<'_>) -> JniResult<()> {
    if value.is_null() {
        return Ok(());
    }
    if env.exception_check() {
        return Err(JniError::JavaException);
    }

    // `env` is valid for this native call, `value` is non-null, and no exception is
    // pending. JNI keeps the local reference valid and does not retain it here.
    // SAFETY: the checked JNI environment and string reference satisfy the call contract.
    let len = unsafe {
        let raw_env = env.get_raw();
        let interface = *raw_env;
        ((*interface).v1_1.GetStringUTFLength)(raw_env, value.as_raw() as sys::jstring)
    };
    let len = usize::try_from(len).map_err(|_| JniError::NullPtr("invalid string length"))?;
    if let Err(error) = validate_request_byte_size(len) {
        let _ = error;
        env.throw_new(
            jni_str!("java/lang/IllegalArgumentException"),
            jni_str!("request exceeds maxRequestBytes"),
        )?;
        return Err(JniError::JavaException);
    }
    Ok(())
}

fn capture_continuation(
    env: &mut Env<'_>,
    continuation: JObject<'_>,
) -> JniResult<JavaContinuation> {
    env.new_global_ref(continuation)
}

#[allow(clippy::needless_pass_by_value)] // Consumes arbitrary start errors at the JNI boundary.
fn throw_start_error(env: &mut Env<'_>, error: impl ToString) {
    let _ = error;
    let _ = env.throw_new(
        jni_str!("java/lang/IllegalStateException"),
        jni_str!("rusted-mail-jni could not start native operation"),
    );
}

fn parse_positive_u32_jlong(value: sys::jlong, name: &str) -> Result<u32, MailJniError> {
    let parsed = u32::try_from(value).map_err(|_| {
        MailJniError::InvalidRequest(format!("{name} must be between 1 and {}", u32::MAX))
    })?;
    if parsed == 0 {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must be greater than zero"
        )));
    }
    Ok(parsed)
}

fn parse_usize_jlong(value: sys::jlong, name: &str) -> Result<usize, MailJniError> {
    usize::try_from(value).map_err(|_| {
        MailJniError::InvalidRequest(format!("{name} must be greater than or equal to zero"))
    })
}

fn parse_positive_usize_jlong(value: sys::jlong, name: &str) -> Result<usize, MailJniError> {
    let parsed = parse_usize_jlong(value, name)?;
    if parsed == 0 {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must be greater than zero"
        )));
    }
    Ok(parsed)
}

fn parse_optional_operation_status(
    env: &mut Env<'_>,
    value: &str,
) -> Result<Option<OfflineOperationStatus>, JniError> {
    match value.trim() {
        "" => Ok(None),
        "PENDING" => Ok(Some(OfflineOperationStatus::Pending)),
        "APPLIED" => Ok(Some(OfflineOperationStatus::Applied)),
        "CONFLICTED" => Ok(Some(OfflineOperationStatus::Conflicted)),
        "FAILED" => Ok(Some(OfflineOperationStatus::Failed)),
        _ => {
            env.throw_new(
                jni_str!("java/lang/IllegalArgumentException"),
                jni_str!("invalid offline operation status"),
            )?;
            Err(JniError::JavaException)
        }
    }
}

fn native_async<T, Fut>(
    operation: &'static str,
    mut env: EnvUnowned<'_>,
    build: impl FnOnce(&mut Env<'_>) -> Result<(JavaVM, Global<JObject<'static>>, Fut), JniError>,
) -> sys::jlong
where
    T: Serialize + Send + 'static,
    Fut: std::future::Future<Output = Result<T, MailJniError>> + Send + 'static,
{
    if operation != "init" {
        init_tracing(None);
    }
    env.with_env(|env| -> Result<sys::jlong, JniError> {
        let operation_id = match build(env) {
            Ok((vm, continuation, future)) => {
                let operation_id =
                    spawn_continuation::<T, Fut>(operation, vm, continuation, future);
                debug!(operation_id, operation, "native operation accepted");
                operation_id
            }
            Err(error) => {
                error!(operation, error = %error, "failed to start native operation");
                throw_start_error(env, error);
                -1
            }
        };
        Ok(operation_id)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jlong_uid_conversion_rejects_invalid_values() {
        assert!(matches!(
            parse_positive_u32_jlong(-1, "uid"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            parse_positive_u32_jlong(0, "uid"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            parse_positive_u32_jlong(i64::from(u32::MAX) + 1, "uid"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert_eq!(
            parse_positive_u32_jlong(i64::from(u32::MAX), "uid").unwrap(),
            u32::MAX
        );
    }

    #[test]
    fn jlong_usize_conversion_rejects_invalid_values() {
        assert!(matches!(
            parse_usize_jlong(-1, "index"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert_eq!(parse_usize_jlong(0, "index").unwrap(), 0);
        assert_eq!(parse_usize_jlong(42, "index").unwrap(), 42);
        assert!(matches!(
            parse_positive_usize_jlong(0, "maxOperations"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert!(matches!(
            parse_positive_usize_jlong(-1, "maxOperations"),
            Err(MailJniError::InvalidRequest(_))
        ));
        assert_eq!(parse_positive_usize_jlong(50, "maxOperations").unwrap(), 50);
    }

    #[test]
    fn cancelling_unknown_operation_returns_false() {
        assert!(!cancel_operation(i64::MAX));
    }
}
