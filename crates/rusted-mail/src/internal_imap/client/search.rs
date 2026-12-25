//! Builders for IMAP `SEARCH` / `UID SEARCH` criteria.

use crate::internal_imap::client::credentials::imap_quoted;

/// A single search criterion in an IMAP `SEARCH` command.
#[derive(Debug, Clone)]
pub enum SearchKey {
    /// `FROM` — messages whose `From` header contains the substring.
    From(String),
    /// `TO` — messages whose `To` header contains the substring.
    To(String),
    /// `SUBJECT` — messages whose `Subject` header contains the substring.
    Subject(String),
    /// `BODY` — messages whose body contains the substring.
    Body(String),
    /// `TEXT` — messages whose header or body contains the substring.
    Text(String),
    /// `SINCE` — messages whose internal date is on or after the given date.
    Since(String),
    /// `BEFORE` — messages whose internal date is before the given date.
    Before(String),
    /// `ON` — messages whose internal date matches the given date.
    On(String),
    /// `SENTSINCE` — messages whose sent date is on or after the given date.
    SentSince(String),
    /// `SENTBEFORE` — messages whose sent date is before the given date.
    SentBefore(String),
    /// `SENTON` — messages whose sent date matches the given date.
    SentOn(String),
    /// `LARGER` — messages larger than the given octet count.
    Larger(u32),
    /// `SMALLER` — messages smaller than the given octet count.
    Smaller(u32),
    /// `KEYWORD` — messages with the given keyword flag.
    Keyword(String),
    /// `UNKEYWORD` — messages without the given keyword flag.
    Unkeyword(String),
    /// `ALL` — every message in the mailbox.
    All,
    /// `ANSWERED` — messages with the `\Answered` flag.
    Answered,
    /// `DELETED` — messages with the `\Deleted` flag.
    Deleted,
    /// `DRAFT` — messages with the `\Draft` flag.
    Draft,
    /// `FLAGGED` — messages with the `\Flagged` flag.
    Flagged,
    /// `RECENT` — messages with the `\Recent` flag.
    Recent,
    /// `SEEN` — messages with the `\Seen` flag.
    Seen,
    /// `UNANSWERED` — messages without the `\Answered` flag.
    Unanswered,
    /// `UNDELETED` — messages without the `\Deleted` flag.
    Undeleted,
    /// `UNDRAFT` — messages without the `\Draft` flag.
    Undraft,
    /// `UNFLAGGED` — messages without the `\Flagged` flag.
    Unflagged,
    /// `UNSEEN` — messages without the `\Seen` flag.
    Unseen,
    /// Conjunction — all of the contained keys must match (space-joined).
    And(Vec<SearchKey>),
    /// `OR` — either of the two keys must match.
    Or(Box<SearchKey>, Box<SearchKey>),
    /// `NOT` — the contained key must not match.
    Not(Box<SearchKey>),
}

impl SearchKey {
    /// Render this criterion as an IMAP search-key string suitable for a
    /// `SEARCH` command.
    #[cfg(test)]
    pub fn to_imap_string(&self) -> String {
        let mut segments = vec![String::new()];
        self.render(&mut segments);
        segments.join("\r\n")
    }

    /// Append this criterion to the last of the command `segments`. Each
    /// string that needs a literal starts a new segment.
    fn render(&self, segments: &mut Vec<String>) {
        match self {
            SearchKey::From(s) => push_string(segments, "FROM ", s),
            SearchKey::To(s) => push_string(segments, "TO ", s),
            SearchKey::Subject(s) => push_string(segments, "SUBJECT ", s),
            SearchKey::Body(s) => push_string(segments, "BODY ", s),
            SearchKey::Text(s) => push_string(segments, "TEXT ", s),
            SearchKey::Since(value) => push_text(segments, &format!("SINCE {value}")),
            SearchKey::Before(value) => push_text(segments, &format!("BEFORE {value}")),
            SearchKey::On(value) => push_text(segments, &format!("ON {value}")),
            SearchKey::SentSince(value) => push_text(segments, &format!("SENTSINCE {value}")),
            SearchKey::SentBefore(value) => push_text(segments, &format!("SENTBEFORE {value}")),
            SearchKey::SentOn(value) => push_text(segments, &format!("SENTON {value}")),
            SearchKey::Larger(value) => push_text(segments, &format!("LARGER {value}")),
            SearchKey::Smaller(value) => push_text(segments, &format!("SMALLER {value}")),
            SearchKey::Keyword(value) => push_text(segments, &format!("KEYWORD {value}")),
            SearchKey::Unkeyword(value) => push_text(segments, &format!("UNKEYWORD {value}")),
            SearchKey::All => push_text(segments, "ALL"),
            SearchKey::Answered => push_text(segments, "ANSWERED"),
            SearchKey::Deleted => push_text(segments, "DELETED"),
            SearchKey::Draft => push_text(segments, "DRAFT"),
            SearchKey::Flagged => push_text(segments, "FLAGGED"),
            SearchKey::Recent => push_text(segments, "RECENT"),
            SearchKey::Seen => push_text(segments, "SEEN"),
            SearchKey::Unanswered => push_text(segments, "UNANSWERED"),
            SearchKey::Undeleted => push_text(segments, "UNDELETED"),
            SearchKey::Undraft => push_text(segments, "UNDRAFT"),
            SearchKey::Unflagged => push_text(segments, "UNFLAGGED"),
            SearchKey::Unseen => push_text(segments, "UNSEEN"),
            SearchKey::And(keys) => {
                for (index, key) in keys.iter().enumerate() {
                    if index > 0 {
                        push_text(segments, " ");
                    }
                    key.render(segments);
                }
            }
            SearchKey::Or(left, right) => {
                push_text(segments, "OR (");
                left.render(segments);
                push_text(segments, ") (");
                right.render(segments);
                push_text(segments, ")");
            }
            SearchKey::Not(key) => {
                push_text(segments, "NOT (");
                key.render(segments);
                push_text(segments, ")");
            }
        }
    }
}

fn push_text(segments: &mut Vec<String>, text: &str) {
    match segments.last_mut() {
        Some(last) => last.push_str(text),
        None => segments.push(text.to_string()),
    }
}

/// Append `name` and a user-supplied string, quoted if possible (RFC 3501
/// §4.3 allows only 7-bit text without CR/LF) and as a literal otherwise.
fn push_string(segments: &mut Vec<String>, name: &str, value: &str) {
    push_text(segments, name);
    if let Ok(quoted) = imap_quoted(value) {
        push_text(segments, &quoted);
    } else {
        push_text(segments, &format!("{{{}}}", value.len()));
        segments.push(value.to_string());
    }
}

/// A convenience builder that wraps a single [`SearchKey`] and renders it to
/// the IMAP search-key string.
pub struct SearchQuery {
    key: SearchKey,
}

impl SearchQuery {
    /// Build a query from an arbitrary [`SearchKey`] (including compound
    /// `And` / `Or` / `Not` trees).
    pub fn new(key: SearchKey) -> Self {
        Self { key }
    }

    /// Shorthand for a `FROM` search.
    pub fn from(addr: &str) -> Self {
        Self::new(SearchKey::From(addr.to_string()))
    }

    /// Shorthand for a `TO` search.
    pub fn to(addr: &str) -> Self {
        Self::new(SearchKey::To(addr.to_string()))
    }

    /// Shorthand for a `SUBJECT` search.
    pub fn subject(text: &str) -> Self {
        Self::new(SearchKey::Subject(text.to_string()))
    }

    /// Consume the builder and render the IMAP search-key string.
    #[cfg(test)]
    pub fn build(self) -> String {
        self.key.to_imap_string()
    }

    /// Render `command` followed by this query, split into the segments
    /// expected by
    /// [`RawClient::execute_segments_collecting`](crate::internal_imap::client::client::RawClient::execute_segments_collecting).
    /// A charset is declared only if the query is not plain ASCII.
    pub(crate) fn into_command(self, command: &str) -> Vec<String> {
        let segments = self.segments();
        let charset = if is_ascii(&segments) {
            ""
        } else {
            "CHARSET UTF-8 "
        };
        with_prefix(segments, &format!("{command} {charset}"))
    }

    /// Like [`Self::into_command`] for `SORT` and `THREAD`, whose charset is
    /// mandatory. Non-ASCII text is always sent, and declared, as UTF-8.
    pub(crate) fn into_charset_command(self, command: &str, charset: &str) -> Vec<String> {
        let segments = self.segments();
        let charset = if is_ascii(&segments) {
            charset
        } else {
            "UTF-8"
        };
        with_prefix(segments, &format!("{command} {charset} "))
    }

    fn segments(&self) -> Vec<String> {
        let mut segments = vec![String::new()];
        self.key.render(&mut segments);
        segments
    }
}

fn is_ascii(segments: &[String]) -> bool {
    segments.iter().all(|segment| segment.is_ascii())
}

fn with_prefix(mut segments: Vec<String>, prefix: &str) -> Vec<String> {
    if let Some(first) = segments.first_mut() {
        first.insert_str(0, prefix);
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_search_key_formatting() {
        assert_eq!(SearchKey::All.to_imap_string(), "ALL");
        assert_eq!(
            SearchKey::From("alice".into()).to_imap_string(),
            "FROM \"alice\""
        );
        assert_eq!(SearchKey::To("bob".into()).to_imap_string(), "TO \"bob\"");
        assert_eq!(
            SearchKey::Subject("hello".into()).to_imap_string(),
            "SUBJECT \"hello\""
        );
        assert_eq!(
            SearchKey::Body("world".into()).to_imap_string(),
            "BODY \"world\""
        );
        assert_eq!(
            SearchKey::Text("foo".into()).to_imap_string(),
            "TEXT \"foo\""
        );
        assert_eq!(
            SearchKey::Since("30-Jun-2026".into()).to_imap_string(),
            "SINCE 30-Jun-2026"
        );
        assert_eq!(
            SearchKey::Before("01-Jul-2026".into()).to_imap_string(),
            "BEFORE 01-Jul-2026"
        );
        assert_eq!(
            SearchKey::On("30-Jun-2026".into()).to_imap_string(),
            "ON 30-Jun-2026"
        );
        assert_eq!(
            SearchKey::SentSince("30-Jun-2026".into()).to_imap_string(),
            "SENTSINCE 30-Jun-2026"
        );
        assert_eq!(
            SearchKey::SentBefore("01-Jul-2026".into()).to_imap_string(),
            "SENTBEFORE 01-Jul-2026"
        );
        assert_eq!(
            SearchKey::SentOn("30-Jun-2026".into()).to_imap_string(),
            "SENTON 30-Jun-2026"
        );
        assert_eq!(SearchKey::Larger(1024).to_imap_string(), "LARGER 1024");
        assert_eq!(SearchKey::Smaller(4096).to_imap_string(), "SMALLER 4096");
        assert_eq!(
            SearchKey::Keyword("$Important".into()).to_imap_string(),
            "KEYWORD $Important"
        );
        assert_eq!(
            SearchKey::Unkeyword("$Junk".into()).to_imap_string(),
            "UNKEYWORD $Junk"
        );
        assert_eq!(SearchKey::Answered.to_imap_string(), "ANSWERED");
        assert_eq!(SearchKey::Deleted.to_imap_string(), "DELETED");
        assert_eq!(SearchKey::Draft.to_imap_string(), "DRAFT");
        assert_eq!(SearchKey::Flagged.to_imap_string(), "FLAGGED");
        assert_eq!(SearchKey::Recent.to_imap_string(), "RECENT");
        assert_eq!(SearchKey::Seen.to_imap_string(), "SEEN");
        assert_eq!(SearchKey::Unanswered.to_imap_string(), "UNANSWERED");
        assert_eq!(SearchKey::Undeleted.to_imap_string(), "UNDELETED");
        assert_eq!(SearchKey::Undraft.to_imap_string(), "UNDRAFT");
        assert_eq!(SearchKey::Unflagged.to_imap_string(), "UNFLAGGED");
        assert_eq!(SearchKey::Unseen.to_imap_string(), "UNSEEN");
    }

    #[test]
    fn test_logical_operators() {
        let and = SearchKey::And(vec![
            SearchKey::From("alice".into()),
            SearchKey::Subject("hello".into()),
        ]);
        assert_eq!(and.to_imap_string(), "FROM \"alice\" SUBJECT \"hello\"");

        let or = SearchKey::Or(Box::new(SearchKey::Seen), Box::new(SearchKey::Recent));
        assert_eq!(or.to_imap_string(), "OR (SEEN) (RECENT)");

        let not = SearchKey::Not(Box::new(SearchKey::Deleted));
        assert_eq!(not.to_imap_string(), "NOT (DELETED)");
    }

    #[test]
    fn test_search_query_builder() {
        let q = SearchQuery::subject("Security Alert");
        assert_eq!(q.build(), "SUBJECT \"Security Alert\"");

        let q = SearchQuery::from("alerts@arlo.com");
        assert_eq!(q.build(), "FROM \"alerts@arlo.com\"");

        let q = SearchQuery::to("user@example.com");
        assert_eq!(q.build(), "TO \"user@example.com\"");
    }

    #[test]
    fn test_search_strings_are_escaped_or_sent_as_literals() {
        let command = |text: &str| SearchQuery::subject(text).into_command("UID SEARCH");
        assert_eq!(
            command(r#"say "hi" \ bye"#),
            [r#"UID SEARCH SUBJECT "say \"hi\" \\ bye""#]
        );
        // CR/LF must not be able to end the command line.
        assert_eq!(
            command("a\"\r\nZ1 DELETE \"Archive"),
            ["UID SEARCH SUBJECT {22}", "a\"\r\nZ1 DELETE \"Archive",]
        );
        let query = SearchKey::And(vec![SearchKey::Text("привіт".into()), SearchKey::Unseen]);
        assert_eq!(
            SearchQuery::new(query.clone()).into_command("UID SEARCH"),
            ["UID SEARCH CHARSET UTF-8 TEXT {12}", "привіт UNSEEN"]
        );
        assert_eq!(
            SearchQuery::new(query).into_charset_command("UID SORT (DATE)", "US-ASCII"),
            ["UID SORT (DATE) UTF-8 TEXT {12}", "привіт UNSEEN"]
        );
    }
}
