//! Cancellation, logging, and OAuth callback JNI entrypoints.

use super::super::{
    EnvUnowned, JClass, JObject, JString, JniError, Reference, ThrowRuntimeExAndDefault,
    cancel_operation, debug, parse_jstring, set_app_logger, set_jni_oauth_token_provider,
    set_tracing_level, sys,
};

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_cancel<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    operation_id: sys::jlong,
) -> sys::jboolean {
    cancel_operation(operation_id)
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_setLogger<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    logger: JObject<'local>,
) {
    env.with_env(|env| -> Result<(), JniError> {
        let vm = env.get_java_vm()?;
        let logger = if logger.is_null() {
            None
        } else {
            Some(env.new_global_ref(logger)?)
        };
        set_app_logger(vm, logger);
        debug!("app logger updated");
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_clearLogger<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
) {
    env.with_env(|env| -> Result<(), JniError> {
        set_app_logger(env.get_java_vm()?, None);
        debug!("app logger cleared");
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_setLogLevel<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    level: JString<'local>,
) {
    env.with_env(|env| -> Result<(), JniError> {
        let level = if level.is_null() {
            None
        } else {
            Some(parse_jstring(env, level)?)
        };
        set_tracing_level(level.as_deref());
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_setOAuthTokenProvider<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    provider: JObject<'local>,
) {
    env.with_env(|env| -> Result<(), JniError> {
        let vm = env.get_java_vm()?;
        let provider = if provider.is_null() {
            None
        } else {
            Some(env.new_global_ref(provider)?)
        };
        set_jni_oauth_token_provider(vm, provider);
        debug!("OAuth token provider updated");
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_clearOAuthTokenProvider<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
) {
    env.with_env(|env| -> Result<(), JniError> {
        set_jni_oauth_token_provider(env.get_java_vm()?, None);
        debug!("OAuth token provider cleared");
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}
