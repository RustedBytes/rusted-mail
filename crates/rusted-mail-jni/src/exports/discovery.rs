//! Runtime initialization and provider-discovery JNI entrypoints.

use super::super::{
    EnvUnowned, JClass, JObject, JString, MailJniError, ProviderDiscovery, ProviderPreset, Value,
    autodiscover_provider, capture_continuation, native_async, parse_jstring, provider_preset,
    set_runtime_config, sys,
};

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_init<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("init", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let config_json = parse_jstring(env, config_json)?;
        Ok((vm, continuation, set_runtime_config(config_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_providerPreset<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    email_or_domain: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<ProviderPreset, _>("providerPreset", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let email_or_domain = parse_jstring(env, email_or_domain)?;
        Ok((vm, continuation, async move {
            provider_preset(&email_or_domain).ok_or(MailJniError::NotFound)
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_autodiscoverProvider<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    email_or_domain: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<ProviderDiscovery, _>("autodiscoverProvider", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let email_or_domain = parse_jstring(env, email_or_domain)?;
        Ok((vm, continuation, autodiscover_provider(email_or_domain)))
    })
}
