//! Local storage, account, trust, synchronization, and offline JNI entrypoints.

use super::super::{
    EnvUnowned, JClass, JObject, JString, LocalMailboxState, LocalMessageRecord, OfflineOperation,
    OfflineReplayResult, StoreSyncStats, StoredAccountRecord, Value, account_credential,
    account_delete, account_get, account_list, account_update_credential, account_upsert,
    capture_continuation, crypto_trust_anchors_import, crypto_trust_delete, crypto_trust_list,
    crypto_trust_policy_get, crypto_trust_policy_upsert, crypto_trust_upsert, local_delete_message,
    local_get_mailbox_state, local_get_message, local_save_mailbox_state, local_search_messages,
    local_upsert_messages, native_async, offline_enqueue_operation, offline_list_operations,
    offline_replay_queue, parse_jstring, parse_optional_operation_status, parse_positive_u32_jlong,
    parse_positive_usize_jlong, sync_store_checkpoint, sync_store_pull, sync_store_push, sys,
    turso_cloud_request,
};

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_localUpsertMessages<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("localUpsertMessages", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, local_upsert_messages(request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_localSearchMessages<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<LocalMessageRecord>, _>("localSearchMessages", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, local_search_messages(request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_localGetMessage<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    mailbox: JString<'local>,
    uid: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<LocalMessageRecord, _>("localGetMessage", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((vm, continuation, async move {
            let uid = parse_positive_u32_jlong(uid, "uid")?;
            local_get_message(account_id, mailbox, uid).await
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_localDeleteMessage<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    mailbox: JString<'local>,
    uid: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("localDeleteMessage", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((vm, continuation, async move {
            let uid = parse_positive_u32_jlong(uid, "uid")?;
            local_delete_message(account_id, mailbox, uid).await
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_localSaveMailboxState<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    state_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("localSaveMailboxState", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let state_json = parse_jstring(env, state_json)?;
        Ok((vm, continuation, local_save_mailbox_state(state_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_localGetMailboxState<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    mailbox: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<LocalMailboxState, _>("localGetMailboxState", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        let mailbox = parse_jstring(env, mailbox)?;
        Ok((
            vm,
            continuation,
            local_get_mailbox_state(account_id, mailbox),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeUpsertAccount<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("storeUpsertAccount", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, account_upsert(request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeListAccounts<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<StoredAccountRecord>, _>("storeListAccounts", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, account_list()))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeGetAccount<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<StoredAccountRecord, _>("storeGetAccount", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        Ok((vm, continuation, account_get(account_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeDeleteAccount<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("storeDeleteAccount", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        Ok((vm, continuation, account_delete(account_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeGetCredential<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("storeGetCredential", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        Ok((vm, continuation, account_credential(account_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeUpdateCredential<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    credential_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("storeUpdateCredential", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        let credential_json = parse_jstring(env, credential_json)?;
        Ok((
            vm,
            continuation,
            account_update_credential(account_id, credential_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_cryptoTrustUpsert<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("cryptoTrustUpsert", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, crypto_trust_upsert(request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_cryptoTrustList<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<rusted_mail::models::CryptoTrustRecord>, _>("cryptoTrustList", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, crypto_trust_list(request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_cryptoTrustDelete<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    record_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("cryptoTrustDelete", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        let record_id = parse_jstring(env, record_id)?;
        Ok((vm, continuation, crypto_trust_delete(account_id, record_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_cryptoTrustPolicyUpsert<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("cryptoTrustPolicyUpsert", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, crypto_trust_policy_upsert(request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_cryptoTrustPolicyGet<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<rusted_mail::models::CryptoTrustPolicy, _>("cryptoTrustPolicyGet", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        Ok((vm, continuation, crypto_trust_policy_get(account_id)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_cryptoTrustAnchorsImport<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<rusted_mail::models::CryptoTrustRecord>, _>(
        "cryptoTrustAnchorsImport",
        env,
        |env| {
            let vm = env.get_java_vm()?;
            let continuation = capture_continuation(env, continuation)?;
            let request_json = parse_jstring(env, request_json)?;
            Ok((vm, continuation, crypto_trust_anchors_import(request_json)))
        },
    )
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeSyncPush<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<StoreSyncStats, _>("storeSyncPush", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, sync_store_push()))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeSyncPull<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<StoreSyncStats, _>("storeSyncPull", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, sync_store_pull()))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_storeSyncCheckpoint<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<StoreSyncStats, _>("storeSyncCheckpoint", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, sync_store_checkpoint()))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_tursoCloudRequest<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("tursoCloudRequest", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let config_json = parse_jstring(env, config_json)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((
            vm,
            continuation,
            turso_cloud_request(config_json, request_json),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_offlineEnqueueOperation<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<OfflineOperation, _>("offlineEnqueueOperation", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let request_json = parse_jstring(env, request_json)?;
        Ok((vm, continuation, offline_enqueue_operation(request_json)))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_offlineListOperations<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    account_id: JString<'local>,
    status: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<OfflineOperation>, _>("offlineListOperations", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        let status = parse_jstring(env, status)?;
        let status = parse_optional_operation_status(env, &status)?;
        Ok((
            vm,
            continuation,
            offline_list_operations(account_id, status),
        ))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_offlineReplayQueue<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    account_id: JString<'local>,
    max_operations: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<OfflineReplayResult, _>("offlineReplayQueue", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let account_id = parse_jstring(env, account_id)?;
        Ok((vm, continuation, async move {
            let max_operations = parse_positive_usize_jlong(max_operations, "maxOperations")?;
            offline_replay_queue(session_id, account_id, max_operations).await
        }))
    })
}
