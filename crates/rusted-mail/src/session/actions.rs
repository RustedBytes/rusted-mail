//! Message mutations and mailbox-management operations.

use super::{
    ClientError, CopyResult, ImapState, MailJniError, MailboxStatus, SelectedSession,
    SpecialFolderAction, StoreAction, UidSetRequest, Value, compact_uid_set, ensure_authenticated,
    imap_rs, info, json, map_imap_error, parse_flag, parse_mailbox_list,
    run_authenticated_mailbox_command, select_mailbox_locked, selected_mut, special_folder_target,
    special_folders, store_flag, validate_mailbox_name, validate_uid_set, warn, with_session,
};

pub async fn select_mailbox(
    session_id: i64,
    mailbox: String,
    read_only: bool,
) -> Result<MailboxStatus, MailJniError> {
    with_session(session_id, |session| async move {
        info!(session_id, mailbox = %mailbox, read_only, "selecting mailbox");
        let mut locked = session.lock().await;
        select_mailbox_locked(&mut locked, &mailbox, read_only).await?;
        info!(session_id, mailbox = %mailbox, read_only, "mailbox selected");
        Ok(MailboxStatus { mailbox, read_only })
    })
    .await
}

pub async fn mark_read(
    session_id: i64,
    uid_json: String,
    read: bool,
) -> Result<Value, MailJniError> {
    let request: UidSetRequest =
        serde_json::from_str(&uid_json).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    info!(
        session_id,
        uid_set = %request.uid_set,
        read,
        "updating read state"
    );
    store_flag(
        session_id,
        request.mailbox,
        request.uid_set,
        "\\Seen".to_string(),
        read,
    )
    .await
}

pub async fn flag_messages(
    session_id: i64,
    uid_json: String,
    flag: String,
    enabled: bool,
) -> Result<Value, MailJniError> {
    let request: UidSetRequest =
        serde_json::from_str(&uid_json).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    info!(
        session_id,
        uid_set = %request.uid_set,
        flag = %flag,
        enabled,
        "updating message flag"
    );
    store_flag(session_id, request.mailbox, request.uid_set, flag, enabled).await
}

pub async fn move_messages(
    session_id: i64,
    uid_json: String,
    target_mailbox: String,
) -> Result<Value, MailJniError> {
    let request: UidSetRequest =
        serde_json::from_str(&uid_json).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_uid_set(&request.uid_set)?;
    validate_mailbox_name(&target_mailbox)?;
    info!(
        session_id,
        uid_set = %request.uid_set,
        target_mailbox = %target_mailbox,
        "moving messages"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        select_mailbox_locked(&mut locked, &request.mailbox, false).await?;
        let session = selected_mut(&mut locked)?;
        match session.uid_move(&request.uid_set, &target_mailbox).await {
            Ok(_) => {}
            Err(imap_rs::client::ClientError::UnsupportedCapability("MOVE")) => {
                warn!(
                    session_id,
                    "server does not advertise MOVE; falling back to UID COPY plus \\Deleted"
                );
                move_by_copy(session, &request.uid_set, &target_mailbox).await?;
            }
            Err(error) => return Err(map_imap_error(error)),
        }
        info!(
            session_id,
            uid_set = %request.uid_set,
            target_mailbox = %target_mailbox,
            "messages moved"
        );
        Ok(json!({}))
    })
    .await
}

/// Emulate `UID MOVE` with the steps listed in RFC 6851 §3.3. The messages
/// are only expunged if UIDPLUS allows to do so selectively.
async fn move_by_copy(
    session: &mut SelectedSession,
    uid_set: &str,
    target_mailbox: &str,
) -> Result<(), MailJniError> {
    // `*` must denote the same messages in every step: one that arrives
    // after the COPY would otherwise be deleted without having been copied.
    let uid_set = if uid_set.contains('*') {
        let uids = session
            .uid_search_raw(&format!("UID {uid_set}"))
            .await
            .map_err(map_imap_error)?;
        if uids.is_empty() {
            return Ok(());
        }
        compact_uid_set(uids)
    } else {
        uid_set.to_string()
    };
    session
        .uid_copy(&uid_set, target_mailbox)
        .await
        .map_err(map_imap_error)?;
    session
        .uid_store(&uid_set, StoreAction::Add, &[parse_flag("\\Deleted")])
        .await
        .map_err(map_imap_error)?;
    if session.capabilities.uidplus {
        match session.uid_expunge(&uid_set).await {
            Ok(_) => {}
            // The messages are moved as far as the user is concerned, and
            // reporting a failure would invite a duplicating retry.
            Err(ClientError::CommandFailed(error)) => {
                warn!(error = %error, "UID EXPUNGE after move rejected; messages stay \\Deleted");
            }
            Err(error) => return Err(map_imap_error(error)),
        }
    }
    Ok(())
}

pub async fn copy_messages(
    session_id: i64,
    uid_json: String,
    target_mailbox: String,
) -> Result<CopyResult, MailJniError> {
    let request: UidSetRequest =
        serde_json::from_str(&uid_json).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_uid_set(&request.uid_set)?;
    validate_mailbox_name(&target_mailbox)?;
    info!(
        session_id,
        uid_set = %request.uid_set,
        source_mailbox = %request.mailbox,
        target_mailbox = %target_mailbox,
        "copying messages"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        select_mailbox_locked(&mut locked, &request.mailbox, true).await?;
        let response = selected_mut(&mut locked)?
            .uid_copy(&request.uid_set, &target_mailbox)
            .await
            .map_err(map_imap_error)?;
        info!(
            session_id,
            uid_set = %request.uid_set,
            source_mailbox = %request.mailbox,
            target_mailbox = %target_mailbox,
            "messages copied"
        );
        Ok(CopyResult {
            target_mailbox,
            copied: true,
            response: String::from_utf8_lossy(&response).trim().to_string(),
        })
    })
    .await
}

pub async fn archive_messages(session_id: i64, uid_json: String) -> Result<Value, MailJniError> {
    move_to_special_folder(session_id, uid_json, SpecialFolderAction::Archive).await
}

pub async fn mark_spam(session_id: i64, uid_json: String) -> Result<Value, MailJniError> {
    move_to_special_folder(session_id, uid_json, SpecialFolderAction::Spam).await
}

pub async fn move_to_trash(session_id: i64, uid_json: String) -> Result<Value, MailJniError> {
    move_to_special_folder(session_id, uid_json, SpecialFolderAction::Trash).await
}

async fn move_to_special_folder(
    session_id: i64,
    uid_json: String,
    action: SpecialFolderAction,
) -> Result<Value, MailJniError> {
    let target = resolve_special_folder(session_id, action).await?;
    info!(
        session_id,
        target_mailbox = %target,
        action = ?action,
        "moving messages to special folder"
    );
    move_messages(session_id, uid_json, target).await
}

pub(super) async fn resolve_special_folder(
    session_id: i64,
    action: SpecialFolderAction,
) -> Result<String, MailJniError> {
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        ensure_authenticated(&mut locked).await?;
        let raw = match &mut locked.imap {
            ImapState::Authenticated(session) => {
                session.list("", "*").await.map_err(map_imap_error)?
            }
            _ => unreachable!(),
        };
        let folders = special_folders(&parse_mailbox_list(&raw));
        special_folder_target(&folders, action)
            .map(ToOwned::to_owned)
            .ok_or(MailJniError::NotFound)
    })
    .await
}

pub async fn delete_messages(
    session_id: i64,
    uid_json: String,
    expunge: bool,
) -> Result<Value, MailJniError> {
    let request: UidSetRequest =
        serde_json::from_str(&uid_json).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    info!(
        session_id,
        uid_set = %request.uid_set,
        expunge,
        "deleting messages"
    );
    let mailbox = request.mailbox;
    let uid_set = request.uid_set;
    store_flag(
        session_id,
        mailbox.clone(),
        uid_set.clone(),
        "\\Deleted".to_string(),
        true,
    )
    .await?;
    if expunge {
        expunge_uids_or_mailbox(session_id, mailbox, uid_set).await?;
    }
    Ok(json!({}))
}

async fn expunge_uids_or_mailbox(
    session_id: i64,
    mailbox: String,
    uid_set: String,
) -> Result<Value, MailJniError> {
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        select_mailbox_locked(&mut locked, &mailbox, false).await?;
        let selected = selected_mut(&mut locked)?;
        if selected.capabilities.uidplus {
            selected
                .uid_expunge(&uid_set)
                .await
                .map_err(map_imap_error)?;
            info!(
                session_id,
                mailbox = %mailbox,
                uid_set = %uid_set,
                "UID expunge completed"
            );
            return Ok(json!({}));
        }
        warn!(
            session_id,
            mailbox = %mailbox,
            uid_set = %uid_set,
            "server does not advertise UIDPLUS; falling back to mailbox EXPUNGE"
        );
        selected.expunge().await.map_err(map_imap_error)?;
        Ok(json!({}))
    })
    .await
}

pub async fn expunge_mailbox(session_id: i64) -> Result<Value, MailJniError> {
    expunge_mailbox_named(session_id, None).await
}

async fn expunge_mailbox_named(
    session_id: i64,
    mailbox: Option<String>,
) -> Result<Value, MailJniError> {
    with_session(session_id, |session| async move {
        let mailbox = mailbox.unwrap_or_else(|| "INBOX".to_string());
        info!(session_id, mailbox = %mailbox, "expunging mailbox");
        let mut locked = session.lock().await;
        select_mailbox_locked(&mut locked, &mailbox, false).await?;
        selected_mut(&mut locked)?
            .expunge()
            .await
            .map_err(map_imap_error)?;
        info!(session_id, mailbox = %mailbox, "mailbox expunged");
        Ok(json!({}))
    })
    .await
}

pub async fn create_mailbox(session_id: i64, mailbox: String) -> Result<Value, MailJniError> {
    run_authenticated_mailbox_command(session_id, "createMailbox", mailbox, |session, mailbox| {
        Box::pin(async move { session.create_mailbox(&mailbox).await })
    })
    .await
}

pub async fn delete_mailbox(session_id: i64, mailbox: String) -> Result<Value, MailJniError> {
    run_authenticated_mailbox_command(session_id, "deleteMailbox", mailbox, |session, mailbox| {
        Box::pin(async move { session.delete_mailbox(&mailbox).await })
    })
    .await
}

pub async fn rename_mailbox(
    session_id: i64,
    from_mailbox: String,
    to_mailbox: String,
) -> Result<Value, MailJniError> {
    validate_mailbox_name(&from_mailbox)?;
    validate_mailbox_name(&to_mailbox)?;
    with_session(session_id, |session| async move {
        info!(
            session_id,
            from_mailbox = %from_mailbox,
            to_mailbox = %to_mailbox,
            "renaming mailbox"
        );
        let mut locked = session.lock().await;
        ensure_authenticated(&mut locked).await?;
        match &mut locked.imap {
            ImapState::Authenticated(session) => session
                .rename_mailbox(&from_mailbox, &to_mailbox)
                .await
                .map_err(map_imap_error)?,
            _ => unreachable!(),
        };
        info!(
            session_id,
            from_mailbox = %from_mailbox,
            to_mailbox = %to_mailbox,
            "mailbox renamed"
        );
        Ok(json!({}))
    })
    .await
}

pub async fn subscribe_mailbox(
    session_id: i64,
    mailbox: String,
    subscribed: bool,
) -> Result<Value, MailJniError> {
    let operation = if subscribed {
        "subscribeMailbox"
    } else {
        "unsubscribeMailbox"
    };
    run_authenticated_mailbox_command(session_id, operation, mailbox, move |session, mailbox| {
        Box::pin(async move {
            if subscribed {
                session.subscribe_mailbox(&mailbox).await
            } else {
                session.unsubscribe_mailbox(&mailbox).await
            }
        })
    })
    .await
}
