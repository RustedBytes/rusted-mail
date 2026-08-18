//! SMTP sending and draft JNI entrypoints.

use super::super::{
    EnvUnowned, JClass, JObject, JString, SaveDraftResult, SendAndSaveResult, SendResult,
    capture_continuation, native_async, parse_jstring, save_draft, save_forward_draft,
    save_reply_draft, send_and_save, send_forward, send_forward_and_save, send_mail, send_reply,
    send_reply_and_save, sys,
};

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_send<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    send_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SendResult, _>("send", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let send_json = parse_jstring(env, send_json)?;
        Ok((vm, continuation, send_mail(session_id, send_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_sendReply<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    reply_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SendResult, _>("sendReply", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let reply_json = parse_jstring(env, reply_json)?;
        Ok((vm, continuation, send_reply(session_id, reply_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_sendForward<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    forward_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SendResult, _>("sendForward", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let forward_json = parse_jstring(env, forward_json)?;
        Ok((vm, continuation, send_forward(session_id, forward_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_sendAndSave<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    send_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SendAndSaveResult, _>("sendAndSave", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let send_json = parse_jstring(env, send_json)?;
        Ok((vm, continuation, send_and_save(session_id, send_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_sendReplyAndSave<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    reply_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SendAndSaveResult, _>("sendReplyAndSave", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let reply_json = parse_jstring(env, reply_json)?;
        Ok((
            vm,
            continuation,
            send_reply_and_save(session_id, reply_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_sendForwardAndSave<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    forward_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SendAndSaveResult, _>("sendForwardAndSave", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let forward_json = parse_jstring(env, forward_json)?;
        Ok((
            vm,
            continuation,
            send_forward_and_save(session_id, forward_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_saveDraft<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    send_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SaveDraftResult, _>("saveDraft", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let send_json = parse_jstring(env, send_json)?;
        Ok((vm, continuation, save_draft(session_id, send_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_saveReplyDraft<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    reply_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SaveDraftResult, _>("saveReplyDraft", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let reply_json = parse_jstring(env, reply_json)?;
        Ok((vm, continuation, save_reply_draft(session_id, reply_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_saveForwardDraft<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    forward_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SaveDraftResult, _>("saveForwardDraft", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let forward_json = parse_jstring(env, forward_json)?;
        Ok((
            vm,
            continuation,
            save_forward_draft(session_id, forward_json),
        ))
    })
}
