//! Stored account profiles and encrypted credentials.

use super::{
    AccountStoreUpsertRequest, Connection, LOCAL_STORE_IO, MailJniError, StoredAccountRecord,
    TursoStore, Value, active_turso_store, commit_turso_write, existing_account_created_at, json,
    map_turso_error, now_ms, params, read_account_records, row_text,
    validate_account_credential_value, validate_account_profile,
};

pub(crate) async fn upsert_account_record(request_json: String) -> Result<Value, MailJniError> {
    let request: AccountStoreUpsertRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_account_profile(&request.profile)?;
    validate_account_credential_value(&request.credential)?;
    let store = active_turso_store().await?;
    let store_guard = LOCAL_STORE_IO.lock().await;
    let now = now_ms();
    let created_at_ms = existing_account_created_at(&store, &request.profile.id)
        .await?
        .unwrap_or(now);
    commit_turso_write(store_guard, store, move |store| async move {
        upsert_account_profile_row(&store, &request, created_at_ms, now).await?;
        upsert_account_credential_row(&store, &request, now).await
    })
    .await?;
    Ok(json!({}))
}

async fn upsert_account_profile_row(
    store: &TursoStore,
    request: &AccountStoreUpsertRequest,
    created_at_ms: u64,
    updated_at_ms: u64,
) -> Result<(), MailJniError> {
    let profile_json = serde_json::to_string(&request.profile)
        .map_err(|e| MailJniError::Internal(format!("failed to serialize account profile: {e}")))?;
    let protocol_json = serde_json::to_string(&request.profile.protocol).map_err(|e| {
        MailJniError::Internal(format!("failed to serialize account protocol: {e}"))
    })?;
    store
        .conn
        .execute(
            "INSERT OR REPLACE INTO accounts (
                id, email, display_name, protocol, profile_json, created_at_ms, updated_at_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                request.profile.id.clone(),
                request.profile.email.clone(),
                request.profile.display_name.clone(),
                protocol_json,
                profile_json,
                i64::try_from(created_at_ms).unwrap_or(i64::MAX),
                i64::try_from(updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .await
        .map(|_| ())
        .map_err(map_turso_error)
}

async fn upsert_account_credential_row(
    store: &TursoStore,
    request: &AccountStoreUpsertRequest,
    updated_at_ms: u64,
) -> Result<(), MailJniError> {
    let credential_json = serde_json::to_string(&request.credential).map_err(|e| {
        MailJniError::Internal(format!("failed to serialize account credential: {e}"))
    })?;
    store
        .conn
        .execute(
            "INSERT OR REPLACE INTO account_credentials (
                account_id, credential_json, updated_at_ms
            ) VALUES (?1, ?2, ?3)",
            params![
                request.profile.id.clone(),
                credential_json,
                i64::try_from(updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .await
        .map(|_| ())
        .map_err(map_turso_error)
}

pub(crate) async fn list_account_records() -> Result<Vec<StoredAccountRecord>, MailJniError> {
    let store = active_turso_store().await?;
    let _store_guard = LOCAL_STORE_IO.lock().await;
    read_account_records(&store, None).await
}

pub(crate) async fn get_account_record(
    account_id: String,
) -> Result<StoredAccountRecord, MailJniError> {
    if account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    let store = active_turso_store().await?;
    let _store_guard = LOCAL_STORE_IO.lock().await;
    read_account_records(&store, Some(&account_id))
        .await?
        .into_iter()
        .next()
        .ok_or(MailJniError::NotFound)
}

pub(crate) async fn delete_account_record(account_id: String) -> Result<Value, MailJniError> {
    if account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    let store = active_turso_store().await?;
    let store_guard = LOCAL_STORE_IO.lock().await;
    let cache_email = unshared_account_email(&store, &account_id).await?;
    commit_turso_write(store_guard, store, move |store| async move {
        for (table, column) in [("account_credentials", "account_id"), ("accounts", "id")] {
            delete_rows(
                &store.conn,
                &format!("DELETE FROM {table} WHERE {column} = ?1"),
                &account_id,
            )
            .await?;
        }
        for table in ACCOUNT_DATA_TABLES {
            delete_rows(
                &store.conn,
                &format!("DELETE FROM {table} WHERE account_id = ?1"),
                &account_id,
            )
            .await?;
            if let Some(email) = &cache_email {
                delete_rows(
                    &store.conn,
                    &format!("DELETE FROM {table} WHERE lower(account_id) = lower(?1)"),
                    email,
                )
                .await?;
            }
        }
        Ok(())
    })
    .await?;
    Ok(json!({}))
}

const ACCOUNT_DATA_TABLES: [&str; 5] = [
    "messages",
    "mailbox_states",
    "offline_operations",
    "crypto_trust_records",
    "crypto_trust_policies",
];

async fn delete_rows(conn: &Connection, sql: &str, key: &str) -> Result<(), MailJniError> {
    conn.execute(sql, [key.to_string()])
        .await
        .map(|_| ())
        .map_err(map_turso_error)
}

/// Returns the account's email when no other stored account is keyed by it.
///
/// Fetched mail is cached under the session's email address rather than the
/// stored account ID, so deleting an account must cover both keys.
async fn unshared_account_email(
    store: &TursoStore,
    account_id: &str,
) -> Result<Option<String>, MailJniError> {
    let accounts = read_account_records(store, None).await?;
    let Some(email) = accounts
        .iter()
        .find(|account| account.profile.id == account_id)
        .map(|account| account.profile.email.trim())
    else {
        return Ok(None);
    };
    let shared = accounts.iter().any(|account| {
        account.profile.id != account_id
            && (account.profile.email.trim().eq_ignore_ascii_case(email)
                || account.profile.id.trim().eq_ignore_ascii_case(email))
    });
    Ok((!shared).then(|| email.to_string()))
}

pub(crate) async fn get_account_credential(account_id: String) -> Result<Value, MailJniError> {
    if account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    let store = active_turso_store().await?;
    let _store_guard = LOCAL_STORE_IO.lock().await;
    let mut rows = store
        .conn
        .query(
            "SELECT credential_json FROM account_credentials WHERE account_id = ?1",
            [account_id],
        )
        .await
        .map_err(map_turso_error)?;
    let row = rows
        .next()
        .await
        .map_err(map_turso_error)?
        .ok_or(MailJniError::NotFound)?;
    serde_json::from_str(&row_text(&row, 0)?)
        .map_err(|e| MailJniError::Internal(format!("failed to parse account credential: {e}")))
}

pub(crate) async fn update_account_credential(
    account_id: String,
    credential_json: String,
) -> Result<Value, MailJniError> {
    if account_id.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "accountId must not be empty".to_string(),
        ));
    }
    let credential: Value = serde_json::from_str(&credential_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_account_credential_value(&credential)?;
    let store = active_turso_store().await?;
    let store_guard = LOCAL_STORE_IO.lock().await;
    if existing_account_created_at(&store, &account_id)
        .await?
        .is_none()
    {
        return Err(MailJniError::NotFound);
    }
    let credential_json = serde_json::to_string(&credential)
        .map_err(|e| MailJniError::Internal(format!("failed to serialize credential: {e}")))?;
    commit_turso_write(store_guard, store, move |store| async move {
        store
            .conn
            .execute(
                "INSERT OR REPLACE INTO account_credentials (
                account_id, credential_json, updated_at_ms
            ) VALUES (?1, ?2, ?3)",
                params![
                    account_id,
                    credential_json,
                    i64::try_from(now_ms()).unwrap_or(i64::MAX),
                ],
            )
            .await
            .map(|_| ())
            .map_err(map_turso_error)
    })
    .await?;
    Ok(json!({}))
}
