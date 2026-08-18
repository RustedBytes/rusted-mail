//! IMAP session, mailbox, fetch, search, and message-action JNI entrypoints.

use super::super::{
    AttachmentChunk, AttachmentData, CopyResult, EnvUnowned, ImapCapabilities, ImapNamespace,
    JClass, JObject, JString, MailboxChanges, MailboxInfo, MailboxQuota, MailboxStats,
    MailboxStatus, MessageBody, MessageSummary, MessageThread, OpenSessionResponse, SpecialFolders,
    SyncResult, Value, archive_messages, capabilities, capture_continuation, check_smtp_connection,
    close_session, copy_messages, create_mailbox, delete_mailbox, delete_messages,
    discover_special_folders, expunge_mailbox, fetch_attachment, fetch_attachment_chunk,
    fetch_message_body, fetch_messages, flag_messages, list_mailboxes, list_subscribed_mailboxes,
    mailbox_quota, mailbox_stats, mark_read, mark_spam, move_messages, move_to_trash, namespace,
    native_async, open_session, parse_jstring, parse_positive_u32_jlong, parse_usize_jlong,
    rename_mailbox, search_messages, select_mailbox, sorted_search_messages, subscribe_mailbox,
    sync_mailbox, sys, thread_messages, wait_for_mailbox_changes,
};

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_openSession<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<OpenSessionResponse, _>("openSession", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_json = parse_jstring(env, account_json)?;
        Ok((vm, continuation, open_session(account_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_checkSmtpConnection<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("checkSmtpConnection", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_json = parse_jstring(env, account_json)?;
        Ok((vm, continuation, check_smtp_connection(account_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_closeSession<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("closeSession", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, close_session(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_listMailboxes<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<MailboxInfo>, _>("listMailboxes", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, list_mailboxes(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_listSubscribedMailboxes<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<MailboxInfo>, _>("listSubscribedMailboxes", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, list_subscribed_mailboxes(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_discoverSpecialFolders<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SpecialFolders, _>("discoverSpecialFolders", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, discover_special_folders(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_capabilities<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    refresh: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<ImapCapabilities, _>("capabilities", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, capabilities(session_id, refresh)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_namespace<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<ImapNamespace, _>("namespace", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, namespace(session_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_mailboxStats<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<MailboxStats, _>("mailboxStats", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((vm, continuation, mailbox_stats(session_id, mailbox)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_syncMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<SyncResult, _>("syncMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, sync_mailbox(session_id, request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_mailboxQuota<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<MailboxQuota, _>("mailboxQuota", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((vm, continuation, mailbox_quota(session_id, mailbox)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_selectMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox: JString<'local>,
    read_only: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<MailboxStatus, _>("selectMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((
            vm,
            continuation,
            select_mailbox(session_id, mailbox, read_only),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_createMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("createMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((vm, continuation, create_mailbox(session_id, mailbox)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_deleteMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("deleteMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((vm, continuation, delete_mailbox(session_id, mailbox)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_renameMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    from_mailbox: JString<'local>,
    to_mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("renameMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let from_mailbox = parse_jstring(env, from_mailbox)?;
        let to_mailbox = parse_jstring(env, to_mailbox)?;
        Ok((
            vm,
            continuation,
            rename_mailbox(session_id, from_mailbox, to_mailbox),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_subscribeMailbox<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    mailbox: JString<'local>,
    subscribed: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("subscribeMailbox", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((
            vm,
            continuation,
            subscribe_mailbox(session_id, mailbox, subscribed),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_fetchMessages<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    query_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<MessageSummary>, _>("fetchMessages", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let query_json = parse_jstring(env, query_json)?;
        Ok((vm, continuation, fetch_messages(session_id, query_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_fetchMessageBody<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid: sys::jlong,
    options_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<MessageBody, _>("fetchMessageBody", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let options_json = parse_jstring(env, options_json)?;
        Ok((vm, continuation, async move {
            let uid = parse_positive_u32_jlong(uid, "uid")?;
            fetch_message_body(session_id, uid, options_json).await
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_fetchAttachment<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid: sys::jlong,
    index: sys::jlong,
    options_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<AttachmentData, _>("fetchAttachment", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let options_json = parse_jstring(env, options_json)?;
        Ok((vm, continuation, async move {
            let uid = parse_positive_u32_jlong(uid, "uid")?;
            let index = parse_usize_jlong(index, "index")?;
            fetch_attachment(session_id, uid, index, options_json).await
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_fetchAttachmentChunk<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid: sys::jlong,
    index: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<AttachmentChunk, _>("fetchAttachmentChunk", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, async move {
            let uid = parse_positive_u32_jlong(uid, "uid")?;
            let index = parse_usize_jlong(index, "index")?;
            fetch_attachment_chunk(session_id, uid, index, request_json).await
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_search<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<u32>, _>("search", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, search_messages(session_id, request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_sortedSearch<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<u32>, _>("sortedSearch", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            sorted_search_messages(session_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_thread<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<MessageThread>, _>("thread", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, thread_messages(session_id, request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_waitForMailboxChanges<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<MailboxChanges, _>("waitForMailboxChanges", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            wait_for_mailbox_changes(session_id, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_markRead<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    read: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("markRead", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        Ok((vm, continuation, mark_read(session_id, uid_json, read)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_flag<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    flag: JString<'local>,
    enabled: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("flag", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        let flag = parse_jstring(env, flag)?;
        Ok((
            vm,
            continuation,
            flag_messages(session_id, uid_json, flag, enabled),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_move<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    target_mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("move", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        let target_mailbox = parse_jstring(env, target_mailbox)?;
        Ok((
            vm,
            continuation,
            move_messages(session_id, uid_json, target_mailbox),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_copy<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    target_mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<CopyResult, _>("copy", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        let target_mailbox = parse_jstring(env, target_mailbox)?;
        Ok((
            vm,
            continuation,
            copy_messages(session_id, uid_json, target_mailbox),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_archive<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("archive", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        Ok((vm, continuation, archive_messages(session_id, uid_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_markSpam<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("markSpam", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        Ok((vm, continuation, mark_spam(session_id, uid_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_moveToTrash<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("moveToTrash", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        Ok((vm, continuation, move_to_trash(session_id, uid_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_delete<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    uid_json: JString<'local>,
    expunge: sys::jboolean,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("delete", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let uid_json = parse_jstring(env, uid_json)?;
        Ok((
            vm,
            continuation,
            delete_messages(session_id, uid_json, expunge),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_expunge<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("expunge", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, expunge_mailbox(session_id)))
    })
}
