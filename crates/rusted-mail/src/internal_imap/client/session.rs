//! Type-state IMAP session. Compile-time enforcement of valid state
//! transitions plus credential-vs-cleartext separation.
//!
//! ## States
//!
//! | State          | Allowed commands |
//! |----------------|------------------|
//! | Unauthenticated | `STARTTLS` (`PlainText` only), `LOGIN` / `AUTHENTICATE` (Tls only), `CAPABILITY`, `LOGOUT`, `NOOP` |
//! | Authenticated  | `SELECT` / `EXAMINE`, `LIST`, `LSUB`, `STATUS`, `LOGOUT`, `NOOP`, `CAPABILITY`, `ENABLE` |
//! | Selected       | All Authenticated commands plus `FETCH`, `STORE`, `SEARCH`, `EXPUNGE`, `IDLE`, `CLOSE`, `UNSELECT`, `MOVE` |
//!
//! ## Capability re-fetch
//!
//! Per RFC 3501 §6.1.1 / RFC 9051 §6.2 capabilities MUST be re-evaluated
//! after STARTTLS and after a successful authentication. The session does
//! this automatically: if the server's tagged OK response carries a
//! `[CAPABILITY …]` response code we use it, otherwise we issue an
//! explicit `CAPABILITY` round-trip.

use std::marker::PhantomData;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use tokio::sync::broadcast;

use crate::internal_imap::client::capabilities::Capabilities;
use crate::internal_imap::client::client::{CONTINUATION_TIMEOUT, Progress, RawClient};
use crate::internal_imap::client::credentials::{OAuthToken, Password, imap_quoted};
use crate::internal_imap::client::error::ClientError;
use crate::internal_imap::client::flags::{Flag, StoreAction};
use crate::internal_imap::client::idle::IdleHandle;
use crate::internal_imap::client::search::SearchQuery;

use imap_core::ast::{DataResponse, FetchAttribute, Response};
use imap_core::parser::parse_response;

// --- State markers -----------------------------------------------------

/// Type-state marker: the session has not yet authenticated.
pub struct Unauthenticated;
/// Type-state marker: the session is authenticated but no mailbox is selected.
pub struct Authenticated;
/// Type-state marker: a mailbox is selected and message commands are available.
pub struct Selected;

// --- Transport markers -------------------------------------------------

/// Transport marker: the connection is cleartext (pre-TLS).
pub struct PlainText;
/// Transport marker: the connection is encrypted with TLS.
pub struct Tls;

/// Generic session enforcing compile-time state transitions.
///
/// `State` is one of [`Unauthenticated`], [`Authenticated`], or [`Selected`];
/// `Transport` is [`PlainText`] or [`Tls`]. The type parameters gate which
/// commands are callable — e.g. `LOGIN` only exists on
/// `Session<Unauthenticated, Tls>`.
pub struct Session<State, Transport> {
    raw: RawClient,
    /// Server capabilities known for this session, refreshed after STARTTLS
    /// and after authentication.
    pub capabilities: Capabilities,
    _state: PhantomData<State>,
    _transport: PhantomData<Transport>,
}

/// The decoded result of a `FETCH` for a single message.
#[derive(Debug, Clone)]
pub struct FetchResult {
    /// The message sequence number.
    pub seq: u32,
    /// The message UID, if it was included in the fetch.
    pub uid: Option<u32>,
    /// Message flags, if they were included in the fetch.
    pub flags: Vec<String>,
    /// Server-side receipt timestamp, if it was included in the fetch.
    pub internal_date: Option<String>,
    /// RFC822 message size in octets, if it was included in the fetch.
    pub size: Option<u32>,
    /// The fetched body bytes (e.g. from `BODY[]`), if requested and present.
    pub body: Option<Vec<u8>>,
}

// --- State-agnostic helpers --------------------------------------------

impl<S, T> Session<S, T> {
    /// Re-tag the session's state. Performs no I/O.
    pub(crate) fn transition_state<NewState>(self) -> Session<NewState, T> {
        Session {
            raw: self.raw,
            capabilities: self.capabilities,
            _state: PhantomData,
            _transport: PhantomData,
        }
    }

    /// Re-tag the session's transport type parameter (e.g. `PlainText` → `Tls`
    /// after a STARTTLS upgrade). Performs no I/O.
    pub fn transition_transport<NewTransport>(self) -> Session<S, NewTransport> {
        Session {
            raw: self.raw,
            capabilities: self.capabilities,
            _state: PhantomData,
            _transport: PhantomData,
        }
    }

    /// Subscribe to untagged server frames for this session
    /// (see [`RawClient::events`](crate::internal_imap::client::client::RawClient::events)).
    pub fn events(&self) -> broadcast::Receiver<Vec<u8>> {
        self.raw.events()
    }

    /// True once the connection can no longer be used and must be replaced.
    pub fn is_broken(&self) -> bool {
        self.raw.is_broken()
    }

    /// `SELECT` or `EXAMINE` a mailbox. Valid with a mailbox already selected,
    /// which the server then deselects (RFC 3501 §6.3.1). The caller is
    /// responsible for tracking the resulting state.
    pub(crate) async fn open_mailbox(
        &mut self,
        mailbox: &str,
        read_only: bool,
    ) -> Result<(), ClientError> {
        let command = if read_only { "EXAMINE" } else { "SELECT" };
        let cmd = format!("{command} {}", imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await.map(|_| ())
    }

    /// Issue an explicit `CAPABILITY` command and update the cached set.
    /// Used after STARTTLS and after authentication when the OK response
    /// did not carry a `[CAPABILITY …]` response code.
    pub async fn refresh_capabilities(&mut self) -> Result<(), ClientError> {
        let (_tagged, frames) = self.raw.execute_collecting("CAPABILITY").await?;
        for event in frames {
            if let Ok((_, response)) = parse_response(&event)
                && self.capabilities.try_update_from(&response)
            {
                return Ok(());
            }
        }
        Ok(())
    }

    /// If `frame` carries a `[CAPABILITY …]` response code, use it; else
    /// issue an explicit `CAPABILITY` round-trip.
    async fn refresh_capabilities_from_frame(&mut self, frame: &[u8]) -> Result<(), ClientError> {
        if let Ok((_, response)) = parse_response(frame)
            && self.capabilities.try_update_from(&response)
        {
            return Ok(());
        }
        self.refresh_capabilities().await
    }
}

impl<T> Session<Unauthenticated, T> {
    /// Wrap a connected [`RawClient`] as a fresh, unauthenticated session with
    /// the given initial capabilities.
    pub fn new(raw: RawClient, capabilities: Capabilities) -> Self {
        Self::new_in_state(raw, capabilities)
    }
}

impl<S, T> Session<S, T> {
    pub(crate) fn new_in_state(raw: RawClient, capabilities: Capabilities) -> Self {
        Self {
            raw,
            capabilities,
            _state: PhantomData,
            _transport: PhantomData,
        }
    }

    /// `LOGOUT` is valid in any state; the session is consumed because the
    /// connection is closed afterwards.
    pub async fn logout(mut self) -> Result<(), ClientError> {
        // Server replies `* BYE` (broadcast) then a tagged OK. Both BYE and
        // ConnectionClosed are acceptable outcomes.
        match self.raw.execute_command("LOGOUT").await {
            Ok(_) | Err(ClientError::ConnectionClosed) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `NOOP` keeps the connection alive and triggers status updates.
    pub async fn noop(&mut self) -> Result<(), ClientError> {
        self.raw.execute_command("NOOP").await.map(|_| ())
    }
}

// --- Unauthenticated/Tls — login & SASL ---------------------------------

impl Session<Unauthenticated, Tls> {
    /// `LOGIN` over TLS. The username and password are sent as IMAP
    /// quoted strings with proper escaping (`"`, `\`).
    ///
    /// Returns [`ClientError::UnsupportedCapability`] if the server advertises
    /// `LOGINDISABLED`, and [`ClientError::CommandFailed`] if the credentials cannot be
    /// represented as quoted strings (8-bit, control bytes, CR, LF). Use
    /// [`Self::authenticate_plain`] in that case.
    pub async fn login(
        mut self,
        user: &str,
        pass: Password,
    ) -> Result<Session<Authenticated, Tls>, ClientError> {
        // RFC 3501 §6.2.3: a client MUST NOT send LOGIN in this case.
        if self.capabilities.login_disabled {
            return Err(ClientError::UnsupportedCapability("LOGIN"));
        }
        let user_q = imap_quoted(user)?;
        let pass_q = pass.as_imap_quoted()?;
        let cmd = format!("LOGIN {user_q} {pass_q}");

        let frame = self.raw.execute_command(&cmd).await?;
        self.refresh_capabilities_from_frame(&frame).await?;
        Ok(self.transition_state())
    }

    /// `AUTHENTICATE PLAIN` (RFC 4616). Credentials travel as base64 over
    /// the SASL exchange — no quoting limitations and 8-bit safe.
    pub async fn authenticate_plain(
        mut self,
        user: &str,
        pass: &Password,
    ) -> Result<Session<Authenticated, Tls>, ClientError> {
        if user.as_bytes().contains(&0) {
            return Err(ClientError::CommandFailed(
                "username must not contain NUL".into(),
            ));
        }
        if pass.as_str().as_bytes().contains(&0) {
            return Err(ClientError::CommandFailed(
                "password must not contain NUL".into(),
            ));
        }

        let mut events = self.raw.events();
        let (_tag, mut reply) = self.raw.send_command_async("AUTHENTICATE PLAIN").await?;

        // Wait for `+ ...` continuation request.
        reply
            .wait_for_continuation(&mut events, CONTINUATION_TIMEOUT)
            .await?;

        // SASL PLAIN: \0<authzid>\0<authcid>\0<password>; we use empty authzid.
        let mut sasl = Vec::with_capacity(2 + user.len() + pass.as_str().len());
        sasl.push(0);
        sasl.extend_from_slice(user.as_bytes());
        sasl.push(0);
        sasl.extend_from_slice(pass.as_str().as_bytes());
        let mut payload = BASE64_STANDARD.encode(&sasl).into_bytes();
        payload.extend_from_slice(b"\r\n");
        self.raw.send_raw(payload).await?;

        let frame = reply.wait(self.raw.default_timeout).await?;
        self.refresh_capabilities_from_frame(&frame).await?;
        Ok(self.transition_state())
    }

    /// `AUTHENTICATE XOAUTH2` for OAuth bearer tokens. The server must
    /// advertise `AUTH=XOAUTH2`.
    pub async fn authenticate_xoauth2(
        mut self,
        user: &str,
        token: &OAuthToken,
    ) -> Result<Session<Authenticated, Tls>, ClientError> {
        if !self.capabilities.auth_xoauth2 {
            return Err(ClientError::UnsupportedCapability("AUTH=XOAUTH2"));
        }
        if user.as_bytes().contains(&0) || token.as_str().as_bytes().contains(&0) {
            return Err(ClientError::CommandFailed(
                "XOAUTH2 username and token must not contain NUL".into(),
            ));
        }

        let mut events = self.raw.events();
        let (_tag, mut reply) = self.raw.send_command_async("AUTHENTICATE XOAUTH2").await?;
        reply
            .wait_for_continuation(&mut events, CONTINUATION_TIMEOUT)
            .await?;

        let sasl = format!("user={user}\x01auth=Bearer {}\x01\x01", token.as_str());
        let mut payload = BASE64_STANDARD.encode(sasl.as_bytes()).into_bytes();
        payload.extend_from_slice(b"\r\n");
        self.raw.send_raw(payload).await?;

        let frame = match reply.progress(&mut events, CONTINUATION_TIMEOUT).await? {
            Progress::Completed(result) => result?,
            Progress::Continuation => {
                // The token was rejected and the server sent the details as a
                // challenge. It only completes the command after a dummy
                // response (RFC 7628 §3.2.3; empty for XOAUTH2).
                self.raw.send_raw(b"\r\n".to_vec()).await?;
                reply.wait(self.raw.default_timeout).await?
            }
        };
        self.refresh_capabilities_from_frame(&frame).await?;
        Ok(self.transition_state())
    }
}

// --- Authenticated -----------------------------------------------------

impl<T> Session<Authenticated, T> {
    /// `COMPRESS DEFLATE` (RFC 4978). After a tagged `OK`, all subsequent
    /// reads and writes use zlib-wrapped DEFLATE compression.
    pub async fn compress_deflate(&mut self) -> Result<(), ClientError> {
        if self.raw.is_deflate_compressed() {
            return Ok(());
        }
        if !self.capabilities.compress_deflate {
            return Err(ClientError::UnsupportedCapability("COMPRESS=DEFLATE"));
        }
        self.raw.compress_deflate().await.map(|_| ())
    }

    /// `ENABLE QRESYNC` (RFC 5161/RFC 7162). This must be done before
    /// issuing a QRESYNC-enabled `SELECT` or `EXAMINE`.
    pub async fn enable_qresync(&mut self) -> Result<(), ClientError> {
        if !self.capabilities.enable || !self.capabilities.qresync {
            return Err(ClientError::UnsupportedCapability("QRESYNC"));
        }
        self.raw.execute_command("ENABLE QRESYNC").await.map(|_| ())
    }

    /// `SELECT` — open a mailbox read-write and transition to `Selected`.
    pub async fn select(mut self, mailbox: &str) -> Result<Session<Selected, T>, ClientError> {
        self.open_mailbox(mailbox, false).await?;
        Ok(self.transition_state())
    }

    /// `EXAMINE` — open a mailbox read-only and transition to `Selected`.
    pub async fn examine(mut self, mailbox: &str) -> Result<Session<Selected, T>, ClientError> {
        self.open_mailbox(mailbox, true).await?;
        Ok(self.transition_state())
    }

    /// `EXAMINE` with RFC 7162 `QRESYNC` parameters. Returns the selected
    /// session plus all response frames observed during the command, including
    /// the tagged completion frame.
    pub async fn examine_qresync(
        mut self,
        mailbox: &str,
        uid_validity: u64,
        last_mod_seq: u64,
        known_uid_set: &str,
    ) -> Result<(Session<Selected, T>, Vec<Vec<u8>>), ClientError> {
        if !self.capabilities.qresync {
            return Err(ClientError::UnsupportedCapability("QRESYNC"));
        }
        let mb = imap_quoted(mailbox)?;
        let known_set = known_uid_set.trim();
        let qresync = if known_set.is_empty() {
            format!("QRESYNC ({uid_validity} {last_mod_seq})")
        } else {
            format!("QRESYNC ({uid_validity} {last_mod_seq} {known_set})")
        };
        let cmd = format!("EXAMINE {mb} ({qresync})");
        let (tagged, mut frames) = self.raw.execute_collecting(&cmd).await?;
        frames.push(tagged);
        Ok((self.transition_state(), frames))
    }

    /// `LIST` — list mailboxes matching `mailbox_mask` under `reference`.
    pub async fn list(
        &mut self,
        reference: &str,
        mailbox_mask: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let cmd = format!(
            "LIST {} {}",
            imap_quoted(reference)?,
            imap_quoted(mailbox_mask)?
        );
        self.run_mailbox_list_command(&cmd, b"* LIST ").await
    }

    /// `LSUB` — list subscribed mailboxes matching `mailbox_mask` under `reference`.
    pub async fn lsub(
        &mut self,
        reference: &str,
        mailbox_mask: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let cmd = format!(
            "LSUB {} {}",
            imap_quoted(reference)?,
            imap_quoted(mailbox_mask)?
        );
        self.run_mailbox_list_command(&cmd, b"* LSUB ").await
    }

    async fn run_mailbox_list_command(
        &mut self,
        cmd: &str,
        response_prefix: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let (tagged, frames) = self.raw.execute_collecting(cmd).await?;
        let mut collected = Vec::new();
        for event in frames {
            if strip_prefix_ci(&event, response_prefix).is_some() {
                collected.extend_from_slice(&event);
            }
        }
        if collected.is_empty() {
            Ok(tagged)
        } else {
            Ok(collected)
        }
    }

    /// `STATUS` — get mailbox metadata without selecting the mailbox.
    pub async fn status(&mut self, mailbox: &str, items: &[&str]) -> Result<Vec<u8>, ClientError> {
        let item_list = if items.is_empty() {
            "MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN".to_string()
        } else {
            items.join(" ")
        };
        let cmd = format!("STATUS {} ({})", imap_quoted(mailbox)?, item_list);
        let (tagged, frames) = self.raw.execute_collecting(&cmd).await?;
        // Matched by name only: the parser rejects 63-bit HIGHESTMODSEQ values.
        Ok(frames
            .into_iter()
            .find(|frame| strip_prefix_ci(frame, b"* STATUS ").is_some())
            .unwrap_or(tagged))
    }

    /// `GETQUOTAROOT` — return raw quota-root/quota frames for a mailbox.
    pub async fn get_quota_root(&mut self, mailbox: &str) -> Result<Vec<u8>, ClientError> {
        if !self.capabilities.quota {
            return Err(ClientError::UnsupportedCapability("QUOTA"));
        }
        let cmd = format!("GETQUOTAROOT {}", imap_quoted(mailbox)?);
        self.run_quota_command(&cmd).await
    }

    /// `GETQUOTA` — return raw quota frames for a quota root.
    pub async fn get_quota(&mut self, root: &str) -> Result<Vec<u8>, ClientError> {
        if !self.capabilities.quota {
            return Err(ClientError::UnsupportedCapability("QUOTA"));
        }
        let cmd = format!("GETQUOTA {}", imap_quoted(root)?);
        self.run_quota_command(&cmd).await
    }

    async fn run_quota_command(&mut self, cmd: &str) -> Result<Vec<u8>, ClientError> {
        let (tagged, frames) = self.raw.execute_collecting(cmd).await?;
        let mut collected = Vec::new();
        for event in frames {
            let upper = String::from_utf8_lossy(&event).to_ascii_uppercase();
            if upper.starts_with("* QUOTA ") || upper.starts_with("* QUOTAROOT ") {
                collected.extend_from_slice(&event);
            }
        }
        if collected.is_empty() {
            Ok(tagged)
        } else {
            Ok(collected)
        }
    }

    /// `NAMESPACE` — return raw namespace frames.
    pub async fn namespace(&mut self) -> Result<Vec<u8>, ClientError> {
        if !self.capabilities.namespace {
            return Err(ClientError::UnsupportedCapability("NAMESPACE"));
        }
        let (tagged, frames) = self.raw.execute_collecting("NAMESPACE").await?;
        for event in frames {
            if String::from_utf8_lossy(&event)
                .to_ascii_uppercase()
                .starts_with("* NAMESPACE ")
            {
                return Ok(event);
            }
        }
        Ok(tagged)
    }

    /// `CREATE` — create a mailbox.
    pub async fn create_mailbox(&mut self, mailbox: &str) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("CREATE {}", imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await
    }

    /// `APPEND` — append a full RFC 5322 message to a mailbox.
    pub async fn append_message(
        &mut self,
        mailbox: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("APPEND {} {{{}}}", imap_quoted(mailbox)?, message.len());
        let mut events = self.raw.events();
        let (_tag, mut reply) = self.raw.send_command_async(&cmd).await?;
        reply
            .wait_for_continuation(&mut events, self.raw.default_timeout)
            .await?;
        let mut payload = Vec::with_capacity(message.len() + 2);
        payload.extend_from_slice(message);
        payload.extend_from_slice(b"\r\n");
        self.raw.send_raw(payload).await?;
        reply.wait(self.raw.default_timeout).await
    }

    /// `DELETE` — delete a mailbox.
    pub async fn delete_mailbox(&mut self, mailbox: &str) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("DELETE {}", imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await
    }

    /// `RENAME` — rename a mailbox.
    pub async fn rename_mailbox(&mut self, from: &str, to: &str) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("RENAME {} {}", imap_quoted(from)?, imap_quoted(to)?);
        self.raw.execute_command(&cmd).await
    }

    /// `SUBSCRIBE` — subscribe to a mailbox.
    pub async fn subscribe_mailbox(&mut self, mailbox: &str) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("SUBSCRIBE {}", imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await
    }

    /// `UNSUBSCRIBE` — unsubscribe from a mailbox.
    pub async fn unsubscribe_mailbox(&mut self, mailbox: &str) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("UNSUBSCRIBE {}", imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await
    }
}

// --- Selected ----------------------------------------------------------

impl<T> Session<Selected, T> {
    /// `FETCH` returning the raw tagged-response bytes.
    pub async fn fetch_raw(
        &mut self,
        sequence_set: &str,
        items: &str,
    ) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("FETCH {sequence_set} {items}");
        self.raw.execute_command(&cmd).await
    }

    /// `FETCH` returning structured [`FetchResult`] entries derived from
    /// the broadcast untagged FETCH frames.
    pub async fn fetch(
        &mut self,
        sequence_set: &str,
        items: &str,
    ) -> Result<Vec<FetchResult>, ClientError> {
        let cmd = format!("FETCH {sequence_set} {items}");
        self.run_fetch(&cmd).await
    }

    /// `UID FETCH` returning structured [`FetchResult`] entries.
    pub async fn uid_fetch(
        &mut self,
        uid_set: &str,
        items: &str,
    ) -> Result<Vec<FetchResult>, ClientError> {
        let cmd = format!("UID FETCH {uid_set} {items}");
        let mut results = self.run_fetch(&cmd).await?;
        // RFC 3501 §6.4.8: responses to UID FETCH always carry the UID, so
        // anything else is an unsolicited flag update.
        results.retain(|result| result.uid.is_some());
        Ok(results)
    }

    async fn run_fetch(&mut self, cmd: &str) -> Result<Vec<FetchResult>, ClientError> {
        let (_tagged, frames) = self.raw.execute_collecting(cmd).await?;

        let mut results = Vec::new();
        for event in frames {
            let event = without_fetch_modseq(event);
            if let Ok((_, Response::Data(DataResponse::Fetch { seq, attributes }))) =
                parse_response(&event)
            {
                let mut uid = None;
                let mut flags = Vec::new();
                let mut internal_date = None;
                let mut size = None;
                let mut body = None;
                for attr in attributes {
                    match attr {
                        FetchAttribute::Uid(u) => uid = Some(u),
                        FetchAttribute::Flags(values) => {
                            flags = values.into_iter().map(ToOwned::to_owned).collect();
                        }
                        FetchAttribute::InternalDate(value) => {
                            internal_date = Some(value.to_string());
                        }
                        FetchAttribute::Rfc822Size(value) => size = Some(value),
                        FetchAttribute::BodySection { data: Some(d), .. } => {
                            body = Some(d.to_vec());
                        }
                        FetchAttribute::Body(b) => body = Some(b.to_vec()),
                        FetchAttribute::Rfc822(b) => body = Some(b.to_vec()),
                        _ => {}
                    }
                }
                results.push(FetchResult {
                    seq,
                    uid,
                    flags,
                    internal_date,
                    size,
                    body,
                });
            }
        }
        Ok(results)
    }

    /// Convenience: fetch the body of the first message in `sequence_set`.
    pub async fn fetch_body(&mut self, sequence_set: &str) -> Result<Option<String>, ClientError> {
        let results = self.fetch(sequence_set, "BODY[]").await?;
        if let Some(res) = results.first()
            && let Some(body) = &res.body
        {
            return Ok(Some(String::from_utf8_lossy(body).into_owned()));
        }
        Ok(None)
    }

    /// `SEARCH` — return the message **sequence numbers** matching `query`.
    pub async fn search(&mut self, query: SearchQuery) -> Result<Vec<u32>, ClientError> {
        self.run_search(&query.into_command("SEARCH")).await
    }

    /// `UID SEARCH` — return the message **UIDs** matching `query`.
    pub async fn uid_search(&mut self, query: SearchQuery) -> Result<Vec<u32>, ClientError> {
        self.run_search(&query.into_command("UID SEARCH")).await
    }

    /// `UID SEARCH` with a caller-rendered criterion string.
    pub async fn uid_search_raw(&mut self, criteria: &str) -> Result<Vec<u32>, ClientError> {
        self.run_search(&[format!("UID SEARCH {criteria}")]).await
    }

    /// `UID SORT` — return sorted message UIDs matching `query`.
    pub async fn uid_sort(
        &mut self,
        sort_criteria: &str,
        charset: &str,
        query: SearchQuery,
    ) -> Result<Vec<u32>, ClientError> {
        if !self.capabilities.sort {
            return Err(ClientError::UnsupportedCapability("SORT"));
        }
        let cmd = query.into_charset_command(&format!("UID SORT ({sort_criteria})"), charset);
        let (_tagged, frames) = self.raw.execute_segments_collecting(&cmd).await?;

        let mut all_ids = Vec::new();
        for event in frames {
            let line = String::from_utf8_lossy(&event);
            let Some(rest) = line.trim().strip_prefix("* SORT ") else {
                continue;
            };
            all_ids.extend(
                rest.split_whitespace()
                    .filter_map(|value| value.parse::<u32>().ok()),
            );
        }
        Ok(all_ids)
    }

    /// `UID THREAD` — return the raw server thread tree payload matching `query`.
    pub async fn uid_thread(
        &mut self,
        algorithm: &str,
        charset: &str,
        query: SearchQuery,
    ) -> Result<String, ClientError> {
        if !self.capabilities.thread {
            return Err(ClientError::UnsupportedCapability("THREAD"));
        }
        let cmd = query.into_charset_command(&format!("UID THREAD {algorithm}"), charset);
        let (_tagged, frames) = self.raw.execute_segments_collecting(&cmd).await?;

        let mut payloads = Vec::new();
        for event in frames {
            let line = String::from_utf8_lossy(&event);
            let Some(rest) = line.trim().strip_prefix("* THREAD") else {
                continue;
            };
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                payloads.push(trimmed.to_string());
            }
        }
        Ok(payloads.join(" "))
    }

    async fn run_search(&mut self, cmd: &[String]) -> Result<Vec<u32>, ClientError> {
        let (_tagged, frames) = self.raw.execute_segments_collecting(cmd).await?;

        let mut all_ids = Vec::new();
        for frame in frames {
            let Some(rest) = strip_prefix_ci(&frame, b"* SEARCH") else {
                continue;
            };
            // A MODSEQ search appends `(MODSEQ n)` (RFC 7162 §3.1.5).
            let line = String::from_utf8_lossy(rest);
            let ids = line.split('(').next().unwrap_or_default();
            all_ids.extend(
                ids.split_ascii_whitespace()
                    .filter_map(|value| value.parse::<u32>().ok()),
            );
        }
        Ok(all_ids)
    }

    /// `STORE` — apply a flag `action` (add / remove / set) to the messages in
    /// `sequence_set` (a sequence-number set such as `"1:5"` or `"1,3,5"`).
    pub async fn store(
        &mut self,
        sequence_set: &str,
        action: StoreAction,
        flags: &[Flag],
    ) -> Result<Vec<u8>, ClientError> {
        let flags_str = flags
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let cmd = format!(
            "STORE {} {} ({})",
            sequence_set,
            action.to_imap_prefix(false),
            flags_str
        );
        self.raw.execute_command(&cmd).await
    }

    /// `UID STORE` — like [`store`](Self::store) but addressed by UID set.
    pub async fn uid_store(
        &mut self,
        uid_set: &str,
        action: StoreAction,
        flags: &[Flag],
    ) -> Result<Vec<u8>, ClientError> {
        let flags_str = flags
            .iter()
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let cmd = format!(
            "UID STORE {} {} ({})",
            uid_set,
            action.to_imap_prefix(false),
            flags_str
        );
        self.raw.execute_command(&cmd).await
    }

    /// `UID COPY` — copy messages addressed by UID set to another mailbox.
    pub async fn uid_copy(&mut self, uid_set: &str, mailbox: &str) -> Result<Vec<u8>, ClientError> {
        let cmd = format!("UID COPY {} {}", uid_set, imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await
    }

    /// `EXPUNGE` — permanently remove messages flagged `\Deleted` from the
    /// selected mailbox.
    pub async fn expunge(&mut self) -> Result<Vec<u8>, ClientError> {
        self.raw.execute_command("EXPUNGE").await
    }

    /// `UID EXPUNGE` — permanently remove only the deleted messages in a UID set.
    pub async fn uid_expunge(&mut self, uid_set: &str) -> Result<Vec<u8>, ClientError> {
        if !self.capabilities.uidplus {
            return Err(ClientError::UnsupportedCapability("UIDPLUS"));
        }
        let cmd = format!("UID EXPUNGE {uid_set}");
        self.raw.execute_command(&cmd).await
    }

    /// `CLOSE` — implicitly expunges deleted messages and transitions back
    /// to `Authenticated`.
    pub async fn close_mailbox(mut self) -> Result<Session<Authenticated, T>, ClientError> {
        self.raw.execute_command("CLOSE").await?;
        Ok(self.transition_state())
    }

    /// Whether `UNSELECT` can be used. It is part of IMAP4rev2 (RFC 9051).
    pub fn supports_unselect(&self) -> bool {
        self.capabilities.unselect || self.capabilities.imap4rev2
    }

    /// `UNSELECT` (RFC 3691) — like `CLOSE` but without expunging. Errors
    /// if the server has not advertised the `UNSELECT` capability.
    pub async fn unselect(mut self) -> Result<Session<Authenticated, T>, ClientError> {
        if !self.supports_unselect() {
            return Err(ClientError::UnsupportedCapability("UNSELECT"));
        }
        self.raw.execute_command("UNSELECT").await?;
        Ok(self.transition_state())
    }

    /// `CHECK` — implementation-defined housekeeping checkpoint.
    pub async fn check(&mut self) -> Result<(), ClientError> {
        self.raw.execute_command("CHECK").await.map(|_| ())
    }

    /// `IDLE` (RFC 2177). Returns an [`IdleHandle`]; call `stop()` on it
    /// to gracefully terminate. Callers must re-issue IDLE at least every
    /// ~28 minutes — see [`crate::internal_imap::client::idle`] for details.
    pub async fn idle(&mut self) -> Result<IdleHandle, ClientError> {
        if !self.capabilities.idle {
            return Err(ClientError::UnsupportedCapability("IDLE"));
        }
        let mut events = self.raw.events();
        let writer = self.raw.writer();
        let (_tag, mut reply) = self.raw.send_command_async("IDLE").await?;
        reply
            .wait_for_continuation(&mut events, CONTINUATION_TIMEOUT)
            .await?;
        Ok(IdleHandle::new(writer, reply))
    }

    /// `MOVE` (RFC 6851). Errors if the server has not advertised `MOVE`.
    pub async fn move_messages(
        &mut self,
        sequence_set: &str,
        mailbox: &str,
    ) -> Result<Vec<u8>, ClientError> {
        if !self.capabilities.move_ext {
            return Err(ClientError::UnsupportedCapability("MOVE"));
        }
        let cmd = format!("MOVE {} {}", sequence_set, imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await
    }

    /// `UID MOVE` (RFC 6851). Errors if the server has not advertised `MOVE`.
    pub async fn uid_move(&mut self, uid_set: &str, mailbox: &str) -> Result<Vec<u8>, ClientError> {
        if !self.capabilities.move_ext {
            return Err(ClientError::UnsupportedCapability("MOVE"));
        }
        let cmd = format!("UID MOVE {} {}", uid_set, imap_quoted(mailbox)?);
        self.raw.execute_command(&cmd).await
    }
}

// --- Helpers -----------------------------------------------------------

fn strip_prefix_ci<'a>(frame: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (head, rest) = frame.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Remove the `MODSEQ (n)` item from a `FETCH` response. CONDSTORE servers
/// add it unasked (RFC 7162 §3.1), but the parser does not know it.
fn without_fetch_modseq(mut frame: Vec<u8>) -> Vec<u8> {
    const ITEM: &[u8] = b"MODSEQ (";
    let mut pos = 0;
    let mut in_quote = false;
    while let Some(&byte) = frame.get(pos) {
        match byte {
            b'\\' if in_quote => pos += 1,
            b'"' => in_quote = !in_quote,
            b'{' if !in_quote => {
                // Jump over the literal, whose content is arbitrary.
                let digits = frame[pos + 1..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_digit())
                    .count();
                let octets = std::str::from_utf8(&frame[pos + 1..=pos + digits])
                    .ok()
                    .and_then(|digits| digits.parse::<usize>().ok())
                    .unwrap_or(0);
                pos = pos.saturating_add(digits + 3).saturating_add(octets);
            }
            b' ' | b'(' if !in_quote && strip_prefix_ci(&frame[pos + 1..], ITEM).is_some() => {
                let Some(len) = frame[pos + 1..].iter().position(|byte| *byte == b')') else {
                    return frame;
                };
                let mut end = pos + 1 + len + 1;
                let start = if byte == b' ' {
                    pos
                } else {
                    // First item: also drop the separator that follows it.
                    end += usize::from(frame.get(end) == Some(&b' '));
                    pos + 1
                };
                frame.drain(start..end);
                return frame;
            }
            _ => {}
        }
        pos += 1;
    }
    frame
}

// --- Tests -------------------------------------------------------------

#[cfg(test)]
mod tests;
