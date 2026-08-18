//! Owned IMAP/SMTP and JMAP session handles.

use super::*;

/// Owned IMAP/SMTP session.
///
/// Call [`close`](Self::close) to perform a clean IMAP logout. Dropping a live
/// session still removes it from the engine so handles cannot leak.
#[derive(Debug)]
#[must_use = "dropping the session immediately closes its engine handle"]
pub struct ImapSession {
    pub(super) id: i64,
    pub(super) closed: bool,
}

// Every operation forwards protocol, validation, or closed-session failures as
// the crate's documented `Error`; repeating that text on each thin method adds
// no method-specific information.
#[allow(clippy::missing_errors_doc)]
impl ImapSession {
    /// Returns the internal session identifier used in diagnostic logs.
    #[must_use]
    pub fn id(&self) -> i64 {
        self.id
    }

    /// Lists all visible mailboxes.
    pub async fn list_mailboxes(&self) -> Result<Vec<MailboxInfo>, Error> {
        crate::session::list_mailboxes(self.id).await
    }

    /// Lists mailboxes to which the account is subscribed.
    pub async fn list_subscribed_mailboxes(&self) -> Result<Vec<MailboxInfo>, Error> {
        crate::session::list_subscribed_mailboxes(self.id).await
    }

    /// Discovers common folders such as Sent, Drafts, Trash, and Archive.
    pub async fn special_folders(&self) -> Result<SpecialFolders, Error> {
        crate::session::discover_special_folders(self.id).await
    }

    /// Returns advertised IMAP capabilities, optionally refreshing them.
    pub async fn capabilities(&self, refresh: bool) -> Result<ImapCapabilities, Error> {
        crate::session::capabilities(self.id, refresh).await
    }

    /// Returns message counts and UID state for a mailbox.
    pub async fn mailbox_stats(&self, mailbox: impl Into<String>) -> Result<MailboxStats, Error> {
        crate::session::mailbox_stats(self.id, mailbox.into()).await
    }

    /// Selects a mailbox for subsequent stateful operations.
    pub async fn select_mailbox(
        &self,
        mailbox: impl Into<String>,
        read_only: bool,
    ) -> Result<MailboxStatus, Error> {
        crate::session::select_mailbox(self.id, mailbox.into(), read_only).await
    }

    /// Fetches typed message summaries.
    pub async fn fetch(&self, options: FetchOptions) -> Result<Vec<MessageSummary>, Error> {
        crate::session::fetch_messages(self.id, to_json(&options)?).await
    }

    /// Fetches and parses a complete message body by UID.
    pub async fn fetch_body(&self, uid: u32, options: BodyOptions) -> Result<MessageBody, Error> {
        crate::session::fetch_message_body(self.id, uid, to_json(&options)?).await
    }

    /// Fetches one decoded attachment by its zero-based body attachment index.
    pub async fn fetch_attachment(
        &self,
        uid: u32,
        index: usize,
        options: BodyOptions,
    ) -> Result<AttachmentData, Error> {
        crate::session::fetch_attachment(self.id, uid, index, to_json(&options)?).await
    }

    /// Searches a mailbox and returns matching UIDs.
    pub async fn search(&self, options: SearchOptions) -> Result<Vec<u32>, Error> {
        crate::session::search_messages(self.id, to_json(&options)?).await
    }

    /// Marks a set of messages as read or unread.
    pub async fn mark_read(&self, messages: &MessageSet, read: bool) -> Result<(), Error> {
        crate::session::mark_read(self.id, to_json(messages)?, read).await?;
        Ok(())
    }

    /// Adds or removes an arbitrary IMAP flag on a set of messages.
    pub async fn set_flag(
        &self,
        messages: &MessageSet,
        flag: impl Into<String>,
        enabled: bool,
    ) -> Result<(), Error> {
        crate::session::flag_messages(self.id, to_json(messages)?, flag.into(), enabled).await?;
        Ok(())
    }

    /// Moves messages to another mailbox.
    pub async fn move_messages(
        &self,
        messages: &MessageSet,
        target_mailbox: impl Into<String>,
    ) -> Result<(), Error> {
        crate::session::move_messages(self.id, to_json(messages)?, target_mailbox.into()).await?;
        Ok(())
    }

    /// Copies messages to another mailbox.
    pub async fn copy_messages(
        &self,
        messages: &MessageSet,
        target_mailbox: impl Into<String>,
    ) -> Result<CopyResult, Error> {
        crate::session::copy_messages(self.id, to_json(messages)?, target_mailbox.into()).await
    }

    /// Moves messages to the account's discovered Archive mailbox.
    pub async fn archive(&self, messages: &MessageSet) -> Result<(), Error> {
        crate::session::archive_messages(self.id, to_json(messages)?).await?;
        Ok(())
    }

    /// Moves messages to the account's discovered Spam or Junk mailbox.
    pub async fn mark_spam(&self, messages: &MessageSet) -> Result<(), Error> {
        crate::session::mark_spam(self.id, to_json(messages)?).await?;
        Ok(())
    }

    /// Moves messages to the account's discovered Trash mailbox.
    pub async fn move_to_trash(&self, messages: &MessageSet) -> Result<(), Error> {
        crate::session::move_to_trash(self.id, to_json(messages)?).await?;
        Ok(())
    }

    /// Marks messages as deleted and optionally expunges them immediately.
    pub async fn delete_messages(&self, messages: &MessageSet, expunge: bool) -> Result<(), Error> {
        crate::session::delete_messages(self.id, to_json(messages)?, expunge).await?;
        Ok(())
    }

    /// Sends a message through the account's SMTP server.
    pub async fn send(&self, message: Message) -> Result<SendResult, Error> {
        crate::session::send_mail(self.id, to_json(&message)?).await
    }

    /// Sends a message and appends it to the discovered Sent mailbox.
    pub async fn send_and_save(&self, message: Message) -> Result<SendAndSaveResult, Error> {
        crate::session::send_and_save(self.id, to_json(&message)?).await
    }

    /// Creates a mailbox.
    pub async fn create_mailbox(&self, mailbox: impl Into<String>) -> Result<(), Error> {
        crate::session::create_mailbox(self.id, mailbox.into()).await?;
        Ok(())
    }

    /// Deletes a mailbox.
    pub async fn delete_mailbox(&self, mailbox: impl Into<String>) -> Result<(), Error> {
        crate::session::delete_mailbox(self.id, mailbox.into()).await?;
        Ok(())
    }

    /// Renames a mailbox.
    pub async fn rename_mailbox(
        &self,
        from: impl Into<String>,
        to: impl Into<String>,
    ) -> Result<(), Error> {
        crate::session::rename_mailbox(self.id, from.into(), to.into()).await?;
        Ok(())
    }

    /// Changes a mailbox subscription.
    pub async fn set_subscribed(
        &self,
        mailbox: impl Into<String>,
        subscribed: bool,
    ) -> Result<(), Error> {
        crate::session::subscribe_mailbox(self.id, mailbox.into(), subscribed).await?;
        Ok(())
    }

    /// Logs out and closes the session.
    pub async fn close(mut self) -> Result<(), Error> {
        crate::session::close_session(self.id).await?;
        self.closed = true;
        Ok(())
    }
}

impl Drop for ImapSession {
    fn drop(&mut self) {
        if !self.closed {
            crate::session::discard_session(self.id);
        }
    }
}

/// Owned JMAP session.
#[derive(Debug)]
#[must_use = "dropping the session immediately closes its engine handle"]
pub struct JmapSession {
    pub(super) id: i64,
    pub(super) default_account_id: String,
    pub(super) closed: bool,
}

#[allow(clippy::missing_errors_doc)]
impl JmapSession {
    /// Returns the internal session identifier used in diagnostic logs.
    #[must_use]
    pub fn id(&self) -> i64 {
        self.id
    }

    /// Returns the active JMAP account identifier.
    #[must_use]
    pub fn default_account_id(&self) -> &str {
        &self.default_account_id
    }

    /// Returns current server session metadata.
    pub async fn session_info(&self) -> Result<JmapSessionInfo, Error> {
        crate::jmap::jmap_session_info(self.id).await
    }

    /// Refreshes JMAP discovery metadata.
    pub async fn refresh(&self) -> Result<JmapSessionInfo, Error> {
        crate::jmap::jmap_refresh_session(self.id).await
    }

    /// Lists all JMAP mailboxes sorted by name.
    pub async fn list_mailboxes(&self) -> Result<Vec<JmapMailbox>, Error> {
        crate::jmap::jmap_list_mailboxes(self.id, r#"{"sortByName":true}"#.to_string()).await
    }

    /// Returns a mailbox by JMAP identifier.
    pub async fn get_mailbox(&self, id: impl Into<String>) -> Result<JmapMailbox, Error> {
        crate::jmap::jmap_get_mailbox(self.id, id.into()).await
    }

    /// Creates a mailbox, optionally beneath a parent mailbox.
    pub async fn create_mailbox(
        &self,
        name: impl Into<String>,
        parent_id: Option<String>,
    ) -> Result<JmapMailbox, Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Request {
            name: String,
            parent_id: Option<String>,
            role: Option<String>,
        }
        crate::jmap::jmap_create_mailbox(
            self.id,
            to_json(&Request {
                name: name.into(),
                parent_id,
                role: None,
            })?,
        )
        .await
    }

    /// Renames a mailbox and returns the updated representation when supplied
    /// by the server.
    pub async fn rename_mailbox(
        &self,
        id: impl Into<String>,
        name: impl Into<String>,
    ) -> Result<Option<JmapMailbox>, Error> {
        crate::jmap::jmap_rename_mailbox(self.id, id.into(), name.into()).await
    }

    /// Deletes a mailbox, optionally deleting messages that would become
    /// mailbox-less.
    pub async fn delete_mailbox(
        &self,
        id: impl Into<String>,
        delete_emails: bool,
    ) -> Result<(), Error> {
        crate::jmap::jmap_delete_mailbox(self.id, id.into(), delete_emails).await?;
        Ok(())
    }

    /// Fetches an email by JMAP identifier.
    pub async fn get_email(&self, id: impl Into<String>) -> Result<JmapEmail, Error> {
        crate::jmap::jmap_get_email(self.id, id.into()).await
    }

    /// Queries email identifiers using typed filters.
    pub async fn query_emails(&self, query: JmapEmailQuery) -> Result<JmapQueryResult, Error> {
        crate::jmap::jmap_query_emails(self.id, to_json(&query)?).await
    }

    /// Adds or removes a JMAP keyword on an email.
    pub async fn set_email_keyword(
        &self,
        id: impl Into<String>,
        keyword: impl Into<String>,
        enabled: bool,
    ) -> Result<Option<JmapEmail>, Error> {
        crate::jmap::jmap_set_email_keyword(self.id, id.into(), keyword.into(), enabled).await
    }

    /// Replaces the mailbox membership of an email.
    pub async fn set_email_mailboxes(
        &self,
        id: impl Into<String>,
        mailbox_ids: impl IntoIterator<Item = String>,
    ) -> Result<Option<JmapEmail>, Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Request {
            mailbox_ids: Vec<String>,
        }
        crate::jmap::jmap_set_email_mailboxes(
            self.id,
            id.into(),
            to_json(&Request {
                mailbox_ids: mailbox_ids.into_iter().collect(),
            })?,
        )
        .await
    }

    /// Removes an email from the account.
    pub async fn destroy_email(&self, id: impl Into<String>) -> Result<(), Error> {
        crate::jmap::jmap_destroy_email(self.id, id.into()).await?;
        Ok(())
    }

    /// Closes the JMAP session.
    pub async fn close(mut self) -> Result<(), Error> {
        crate::jmap::jmap_close_session(self.id).await?;
        self.closed = true;
        Ok(())
    }
}

impl Drop for JmapSession {
    fn drop(&mut self) {
        if !self.closed {
            crate::jmap::discard_jmap_session(self.id);
        }
    }
}
