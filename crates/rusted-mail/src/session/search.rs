//! Message search, threading, and mailbox event polling.

use super::{
    Duration, IdleRequest, MailJniError, MailboxChanges, MessageThread, SearchRequest,
    SelectedSession, SortRequest, ThreadRequest, debug, info, mailbox_change_event, map_imap_error,
    parse_thread_response, reconnect_locked, search_query_from_request, select_mailbox_locked,
    selected_mut, should_retry_read_error, sort_criteria_from_request,
    thread_algorithm_from_request, with_session,
};

pub async fn search_messages(
    session_id: i64,
    request_json: String,
) -> Result<Vec<u32>, MailJniError> {
    let request: SearchRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    debug!(
        session_id,
        mailbox = %request.mailbox,
        query = %request.query,
        "searching messages"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        let mut retried = false;
        let matches = loop {
            let result = async {
                select_mailbox_locked(&mut locked, &request.mailbox, true).await?;
                let query = search_query_from_request(&request)?;
                selected_mut(&mut locked)?
                    .uid_search(query)
                    .await
                    .map_err(map_imap_error)
            }
            .await;
            match result {
                Ok(matches) => break matches,
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        info!(
            session_id,
            mailbox = %request.mailbox,
            match_count = matches.len(),
            "message search completed"
        );
        Ok(matches)
    })
    .await
}

pub async fn sorted_search_messages(
    session_id: i64,
    request_json: String,
) -> Result<Vec<u32>, MailJniError> {
    let request: SortRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let sort_criteria = sort_criteria_from_request(&request)?;
    debug!(
        session_id,
        mailbox = %request.search.mailbox,
        criteria = %sort_criteria,
        charset = %request.charset,
        "sorting messages"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        let mut retried = false;
        let matches = loop {
            let result = async {
                select_mailbox_locked(&mut locked, &request.search.mailbox, true).await?;
                let query = search_query_from_request(&request.search)?;
                selected_mut(&mut locked)?
                    .uid_sort(&sort_criteria, &request.charset, query)
                    .await
                    .map_err(map_imap_error)
            }
            .await;
            match result {
                Ok(matches) => break matches,
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        info!(
            session_id,
            mailbox = %request.search.mailbox,
            match_count = matches.len(),
            "message sort completed"
        );
        Ok(matches)
    })
    .await
}

pub async fn thread_messages(
    session_id: i64,
    request_json: String,
) -> Result<Vec<MessageThread>, MailJniError> {
    let request: ThreadRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let algorithm = thread_algorithm_from_request(&request)?;
    debug!(
        session_id,
        mailbox = %request.search.mailbox,
        algorithm,
        charset = %request.charset,
        "threading messages"
    );
    with_session(session_id, |session| async move {
        let mut locked = session.lock().await;
        let mut retried = false;
        let raw = loop {
            let result = async {
                select_mailbox_locked(&mut locked, &request.search.mailbox, true).await?;
                let query = search_query_from_request(&request.search)?;
                selected_mut(&mut locked)?
                    .uid_thread(algorithm, &request.charset, query)
                    .await
                    .map_err(map_imap_error)
            }
            .await;
            match result {
                Ok(raw) => break raw,
                Err(error) if !retried && should_retry_read_error(&error) => {
                    retried = true;
                    reconnect_locked(session_id, &mut locked).await?;
                }
                Err(error) => return Err(error),
            }
        };
        let threads = parse_thread_response(&raw)?;
        info!(
            session_id,
            mailbox = %request.search.mailbox,
            thread_count = threads.len(),
            "message thread completed"
        );
        Ok(threads)
    })
    .await
}

pub async fn wait_for_mailbox_changes(
    session_id: i64,
    request_json: String,
) -> Result<MailboxChanges, MailJniError> {
    let request: IdleRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_idle_request(&request)?;

    with_session(session_id, |session| async move {
        info!(
            session_id,
            mailbox = %request.mailbox,
            timeout_ms = request.timeout_ms,
            max_events = request.max_events,
            "waiting for mailbox changes"
        );
        let mut locked = session.lock().await;
        select_mailbox_locked(&mut locked, &request.mailbox, true).await?;
        let selected = selected_mut(&mut locked)?;
        let (changes, timed_out) =
            collect_mailbox_changes(selected, request.timeout_ms, request.max_events).await?;
        info!(
            session_id,
            mailbox = %request.mailbox,
            event_count = changes.len(),
            timed_out,
            "mailbox change wait completed"
        );
        Ok(MailboxChanges {
            mailbox: request.mailbox,
            timed_out,
            events: changes,
        })
    })
    .await
}

fn validate_idle_request(request: &IdleRequest) -> Result<(), MailJniError> {
    if request.timeout_ms == 0 {
        return Err(MailJniError::InvalidRequest(
            "timeoutMs must be greater than zero".to_string(),
        ));
    }
    if request.max_events == 0 {
        return Err(MailJniError::InvalidRequest(
            "maxEvents must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

async fn collect_mailbox_changes(
    selected: &mut SelectedSession,
    timeout_ms: u64,
    max_events: usize,
) -> Result<(Vec<crate::models::MailboxChangeEvent>, bool), MailJniError> {
    let mut events = selected.events();
    let idle = selected.idle().await.map_err(map_imap_error)?;
    let (changes, timed_out) = receive_mailbox_events(&mut events, timeout_ms, max_events).await?;
    idle.stop().await.map_err(map_imap_error)?;
    Ok((changes, timed_out))
}

async fn receive_mailbox_events(
    events: &mut tokio::sync::broadcast::Receiver<Vec<u8>>,
    timeout_ms: u64,
    max_events: usize,
) -> Result<(Vec<crate::models::MailboxChangeEvent>, bool), MailJniError> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let mut changes = Vec::new();
    while changes.len() < max_events {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok((changes, true));
        }
        let recv = tokio::sync::broadcast::Receiver::recv(events);
        match tokio::time::timeout(deadline - now, recv).await {
            Ok(Ok(raw)) => changes.push(mailbox_change_event(&raw)),
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                return Err(MailJniError::Network(
                    "IMAP event stream closed".to_string(),
                ));
            }
            Err(_) => return Ok((changes, true)),
        }
    }
    Ok((changes, false))
}
