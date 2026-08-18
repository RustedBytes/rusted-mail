//! JMAP JNI entrypoints.

use super::super::{
    EnvUnowned, JClass, JObject, JString, JmapEmail, JmapMailbox, JmapOpenSessionResponse,
    JmapQueryResult, JmapSessionInfo, Value, capture_continuation, jmap_close_session,
    jmap_create_mailbox, jmap_delete_mailbox, jmap_destroy_email, jmap_get_email, jmap_get_mailbox,
    jmap_import_email, jmap_list_mailboxes, jmap_open_session, jmap_query_emails,
    jmap_refresh_session, jmap_rename_mailbox, jmap_session_info, jmap_set_email_keyword,
    jmap_set_email_keywords, jmap_set_email_mailboxes, native_async, parse_jstring, sys,
};

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapOpenSession<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapOpenSessionResponse, _>("jmapOpenSession", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let config_json = parse_jstring(env, config_json)?;
        Ok((vm, continuation, jmap_open_session(config_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapCloseSession<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("jmapCloseSession", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, jmap_close_session(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapSessionInfo<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapSessionInfo, _>("jmapSessionInfo", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, jmap_session_info(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapRefreshSession<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapSessionInfo, _>("jmapRefreshSession", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, jmap_refresh_session(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapListMailboxes<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<JmapMailbox>, _>("jmapListMailboxes", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            jmap_list_mailboxes(session_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapGetMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapMailbox, _>("jmapGetMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox_id = parse_jstring(env, mailbox_id)?;
        Ok((vm, continuation, jmap_get_mailbox(session_id, mailbox_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapCreateMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapMailbox, _>("jmapCreateMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            jmap_create_mailbox(session_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapRenameMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox_id: JString<'local>,
    name: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Option<JmapMailbox>, _>("jmapRenameMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox_id = parse_jstring(env, mailbox_id)?;
        let name = parse_jstring(env, name)?;
        Ok((
            vm,
            continuation,
            jmap_rename_mailbox(session_id, mailbox_id, name),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapDeleteMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox_id: JString<'local>,
    delete_emails: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("jmapDeleteMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox_id = parse_jstring(env, mailbox_id)?;
        Ok((
            vm,
            continuation,
            jmap_delete_mailbox(session_id, mailbox_id, delete_emails),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapQueryEmails<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapQueryResult, _>("jmapQueryEmails", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            jmap_query_emails(session_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapGetEmail<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    email_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapEmail, _>("jmapGetEmail", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let email_id = parse_jstring(env, email_id)?;
        Ok((vm, continuation, jmap_get_email(session_id, email_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapImportEmail<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<JmapEmail, _>("jmapImportEmail", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            jmap_import_email(session_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapSetEmailKeyword<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    email_id: JString<'local>,
    keyword: JString<'local>,
    enabled: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Option<JmapEmail>, _>("jmapSetEmailKeyword", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let email_id = parse_jstring(env, email_id)?;
        let keyword = parse_jstring(env, keyword)?;
        Ok((
            vm,
            continuation,
            jmap_set_email_keyword(session_id, email_id, keyword, enabled),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapSetEmailKeywords<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    email_id: JString<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Option<JmapEmail>, _>("jmapSetEmailKeywords", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let email_id = parse_jstring(env, email_id)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            jmap_set_email_keywords(session_id, email_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapSetEmailMailboxes<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    email_id: JString<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Option<JmapEmail>, _>("jmapSetEmailMailboxes", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let email_id = parse_jstring(env, email_id)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            jmap_set_email_mailboxes(session_id, email_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_jmapDestroyEmail<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    email_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("jmapDestroyEmail", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let email_id = parse_jstring(env, email_id)?;
        Ok((vm, continuation, jmap_destroy_email(session_id, email_id)))
    })
}
