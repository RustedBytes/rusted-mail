//! Typed IMAP fetch, search, message-set, and JMAP query options.

use super::Serialize;
pub use crate::models::JmapEmailSort;

/// Options for fetching IMAP message summaries.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[must_use]
pub struct FetchOptions {
    mailbox: String,
    uid_set: String,
    limit: usize,
    include_preview: bool,
}

impl FetchOptions {
    /// Fetches messages from `INBOX` for the supplied IMAP UID set.
    pub fn new(uid_set: impl Into<String>) -> Self {
        Self {
            mailbox: "INBOX".to_string(),
            uid_set: uid_set.into(),
            limit: 100,
            include_preview: true,
        }
    }

    /// Selects the mailbox to fetch.
    pub fn mailbox(mut self, mailbox: impl Into<String>) -> Self {
        self.mailbox = mailbox.into();
        self
    }

    /// Limits the number of returned summaries.
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    /// Controls generation of text previews.
    pub fn include_preview(mut self, include: bool) -> Self {
        self.include_preview = include;
        self
    }
}

/// Options for fetching a parsed message body.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[must_use]
pub struct BodyOptions {
    mailbox: String,
    mark_seen: bool,
    include_raw: bool,
}

impl Default for BodyOptions {
    fn default() -> Self {
        Self {
            mailbox: "INBOX".to_string(),
            mark_seen: false,
            include_raw: false,
        }
    }
}

impl BodyOptions {
    /// Selects the source mailbox.
    pub fn mailbox(mut self, mailbox: impl Into<String>) -> Self {
        self.mailbox = mailbox.into();
        self
    }

    /// Marks the message as seen while fetching it.
    pub fn mark_seen(mut self, mark_seen: bool) -> Self {
        self.mark_seen = mark_seen;
        self
    }

    /// Includes the original RFC 5322 source in the response.
    pub fn include_raw(mut self, include_raw: bool) -> Self {
        self.include_raw = include_raw;
        self
    }
}

/// Builder-style IMAP search criteria.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[must_use]
pub struct SearchOptions {
    mailbox: String,
    query: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seen: Option<bool>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            mailbox: "INBOX".to_string(),
            query: String::new(),
            from: None,
            to: None,
            subject: None,
            text: None,
            seen: None,
        }
    }
}

impl SearchOptions {
    /// Creates empty search criteria for `INBOX`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Selects the mailbox to search.
    pub fn mailbox(mut self, mailbox: impl Into<String>) -> Self {
        self.mailbox = mailbox.into();
        self
    }

    /// Sets a raw IMAP search expression.
    pub fn query(mut self, query: impl Into<String>) -> Self {
        self.query = query.into();
        self
    }

    /// Matches the `From` header.
    pub fn from(mut self, value: impl Into<String>) -> Self {
        self.from = Some(value.into());
        self
    }

    /// Matches the `To` header.
    pub fn to(mut self, value: impl Into<String>) -> Self {
        self.to = Some(value.into());
        self
    }

    /// Matches the subject.
    pub fn subject(mut self, value: impl Into<String>) -> Self {
        self.subject = Some(value.into());
        self
    }

    /// Matches text anywhere in the message.
    pub fn text(mut self, value: impl Into<String>) -> Self {
        self.text = Some(value.into());
        self
    }

    /// Filters by the IMAP `\\Seen` flag.
    pub fn seen(mut self, seen: bool) -> Self {
        self.seen = Some(seen);
        self
    }
}

/// A set of IMAP message UIDs in one mailbox.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MessageSet {
    mailbox: String,
    uid_set: String,
}

impl MessageSet {
    /// Creates a message set from a mailbox and IMAP UID-set expression.
    #[must_use]
    pub fn new(mailbox: impl Into<String>, uid_set: impl Into<String>) -> Self {
        Self {
            mailbox: mailbox.into(),
            uid_set: uid_set.into(),
        }
    }

    /// Returns the source mailbox.
    #[must_use]
    pub fn mailbox(&self) -> &str {
        &self.mailbox
    }

    /// Returns the IMAP UID-set expression.
    #[must_use]
    pub fn uids(&self) -> &str {
        &self.uid_set
    }
}

/// Filters used when querying JMAP email identifiers.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
#[must_use]
pub struct JmapEmailQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    in_mailbox: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    has_attachment: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sort: Vec<JmapEmailSort>,
    descending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    position: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
    calculate_total: bool,
}

impl JmapEmailQuery {
    /// Creates an unfiltered email query.
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts results to one mailbox identifier.
    pub fn in_mailbox(mut self, id: impl Into<String>) -> Self {
        self.in_mailbox = Some(id.into());
        self
    }

    /// Matches text across supported message properties.
    pub fn text(mut self, value: impl Into<String>) -> Self {
        self.text = Some(value.into());
        self
    }

    /// Matches a sender address or name.
    pub fn from(mut self, value: impl Into<String>) -> Self {
        self.from = Some(value.into());
        self
    }

    /// Matches a recipient address or name.
    pub fn to(mut self, value: impl Into<String>) -> Self {
        self.to = Some(value.into());
        self
    }

    /// Matches the email subject.
    pub fn subject(mut self, value: impl Into<String>) -> Self {
        self.subject = Some(value.into());
        self
    }

    /// Filters by attachment presence.
    pub fn has_attachment(mut self, value: bool) -> Self {
        self.has_attachment = Some(value);
        self
    }

    /// Orders results by the given properties, most significant first.
    pub fn sort(mut self, sort: impl IntoIterator<Item = JmapEmailSort>) -> Self {
        self.sort = sort.into_iter().collect();
        self
    }

    /// Reverses the requested sort order, for example to list newest mail first.
    pub fn descending(mut self, value: bool) -> Self {
        self.descending = value;
        self
    }

    /// Skips results before this zero-based index; negative values count from the end.
    pub fn position(mut self, value: i32) -> Self {
        self.position = Some(value);
        self
    }

    /// Limits the number of returned identifiers. Servers may apply a lower limit.
    pub fn limit(mut self, value: usize) -> Self {
        self.limit = Some(value);
        self
    }

    /// Asks the server to report the total number of matches.
    pub fn calculate_total(mut self, value: bool) -> Self {
        self.calculate_total = value;
        self
    }
}
