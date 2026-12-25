//! IMAP search, sort, thread, and UID-set parsing.

use super::{
    MailJniError, MessageThread, OptionalSearchField, SearchKey, SearchQuery, SearchRequest,
    SortCriterion, SortRequest, ThreadAlgorithm, ThreadRequest,
};

#[cfg(test)]
pub(crate) fn parse_search_query(query: &str) -> SearchQuery {
    match query.trim().to_ascii_uppercase().as_str() {
        "" | "ALL" => SearchQuery::new(SearchKey::All),
        "SEEN" => SearchQuery::new(SearchKey::Seen),
        "UNSEEN" => SearchQuery::new(SearchKey::Unseen),
        "FLAGGED" => SearchQuery::new(SearchKey::Flagged),
        "UNFLAGGED" => SearchQuery::new(SearchKey::Unflagged),
        "DELETED" => SearchQuery::new(SearchKey::Deleted),
        "UNDELETED" => SearchQuery::new(SearchKey::Undeleted),
        _ => SearchQuery::new(SearchKey::Text(query.to_string())),
    }
}

pub(crate) fn search_query_from_request(
    request: &SearchRequest,
) -> Result<SearchQuery, MailJniError> {
    let mut keys = Vec::with_capacity(search_key_capacity(request));
    validate_search_text(&request.query)?;
    push_legacy_search_query(&mut keys, &request.query);
    push_search_text_keys(&mut keys, request)?;
    push_search_flag_keys(&mut keys, request);
    push_search_date_keys(&mut keys, request)?;
    push_search_size_keys(&mut keys, request);
    push_search_keyword_keys(&mut keys, request)?;

    Ok(match keys.len() {
        0 => SearchQuery::new(SearchKey::All),
        1 => SearchQuery::new(keys.remove(0)),
        _ => SearchQuery::new(SearchKey::And(keys)),
    })
}

fn search_key_capacity(request: &SearchRequest) -> usize {
    1 + request.keywords.len() + request.unkeywords.len()
}

/// CR, LF and NUL cannot occur in the text being searched, and must not reach
/// the command line.
fn validate_search_text(value: &str) -> Result<(), MailJniError> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(MailJniError::InvalidRequest(
            "search text must not contain CR, LF, or NUL".to_string(),
        ));
    }
    Ok(())
}

fn push_search_text_keys(
    keys: &mut Vec<SearchKey>,
    request: &SearchRequest,
) -> Result<(), MailJniError> {
    let fields: [OptionalSearchField<'_>; 5] = [
        (&request.from, SearchKey::From),
        (&request.to, SearchKey::To),
        (&request.subject, SearchKey::Subject),
        (&request.body, SearchKey::Body),
        (&request.text, SearchKey::Text),
    ];
    for (value, make_key) in fields {
        if let Some(value) = non_empty_option(value.as_deref()) {
            validate_search_text(value)?;
            keys.push(make_key(value.to_string()));
        }
    }
    Ok(())
}

fn push_search_flag_keys(keys: &mut Vec<SearchKey>, request: &SearchRequest) {
    let fields = [
        (request.seen, SearchKey::Seen, SearchKey::Unseen),
        (request.flagged, SearchKey::Flagged, SearchKey::Unflagged),
        (request.deleted, SearchKey::Deleted, SearchKey::Undeleted),
        (request.answered, SearchKey::Answered, SearchKey::Unanswered),
    ];
    for (value, enabled_key, disabled_key) in fields {
        if let Some(enabled) = value {
            keys.push(if enabled { enabled_key } else { disabled_key });
        }
    }
}

fn push_search_date_keys(
    keys: &mut Vec<SearchKey>,
    request: &SearchRequest,
) -> Result<(), MailJniError> {
    let fields: [OptionalSearchField<'_>; 6] = [
        (&request.since, SearchKey::Since),
        (&request.before, SearchKey::Before),
        (&request.on, SearchKey::On),
        (&request.sent_since, SearchKey::SentSince),
        (&request.sent_before, SearchKey::SentBefore),
        (&request.sent_on, SearchKey::SentOn),
    ];
    for (value, make_key) in fields {
        if let Some(value) = normalized_search_date(value.as_deref())? {
            keys.push(make_key(value));
        }
    }
    Ok(())
}

fn push_search_size_keys(keys: &mut Vec<SearchKey>, request: &SearchRequest) {
    if let Some(size) = request.larger {
        keys.push(SearchKey::Larger(size));
    }
    if let Some(size) = request.smaller {
        keys.push(SearchKey::Smaller(size));
    }
}

fn push_search_keyword_keys(
    keys: &mut Vec<SearchKey>,
    request: &SearchRequest,
) -> Result<(), MailJniError> {
    for keyword in &request.keywords {
        keys.push(SearchKey::Keyword(validate_search_atom(keyword)?));
    }
    for keyword in &request.unkeywords {
        keys.push(SearchKey::Unkeyword(validate_search_atom(keyword)?));
    }
    Ok(())
}

fn normalized_search_date(value: Option<&str>) -> Result<Option<String>, MailJniError> {
    let Some(value) = non_empty_option(value) else {
        return Ok(None);
    };
    if let Some(normalized) = normalize_iso_search_date(value)? {
        return Ok(Some(normalized));
    }
    validate_imap_search_date(value)?;
    Ok(Some(value.to_string()))
}

fn normalize_iso_search_date(value: &str) -> Result<Option<String>, MailJniError> {
    let parts: Vec<_> = value.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Ok(None);
    }
    let year = parts[0]
        .parse::<u16>()
        .map_err(|_| invalid_search_date(value))?;
    let month = parts[1]
        .parse::<u8>()
        .map_err(|_| invalid_search_date(value))?;
    let day = parts[2]
        .parse::<u8>()
        .map_err(|_| invalid_search_date(value))?;
    validate_search_date_parts(day, month, year, value)?;
    Ok(Some(format!("{day}-{}-{year:04}", imap_month_name(month))))
}

fn validate_imap_search_date(value: &str) -> Result<(), MailJniError> {
    let parts: Vec<_> = value.split('-').collect();
    if parts.len() != 3 || parts[1].len() != 3 || parts[2].len() != 4 {
        return Err(invalid_search_date(value));
    }
    let day = parts[0]
        .parse::<u8>()
        .map_err(|_| invalid_search_date(value))?;
    let month = imap_month_number(parts[1]).ok_or_else(|| invalid_search_date(value))?;
    let year = parts[2]
        .parse::<u16>()
        .map_err(|_| invalid_search_date(value))?;
    validate_search_date_parts(day, month, year, value)
}

fn validate_search_date_parts(
    day: u8,
    month: u8,
    year: u16,
    original: &str,
) -> Result<(), MailJniError> {
    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(month, year) {
        return Err(invalid_search_date(original));
    }
    Ok(())
}

fn invalid_search_date(value: &str) -> MailJniError {
    MailJniError::InvalidRequest(format!(
        "invalid IMAP search date {value}; use YYYY-MM-DD or DD-Mon-YYYY"
    ))
}

fn days_in_month(month: u8, year: u16) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn imap_month_name(month: u8) -> &'static str {
    match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => unreachable!(),
    }
}

fn imap_month_number(value: &str) -> Option<u8> {
    match value.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// ATOM-CHAR of RFC 3501 §9, plus `]`, which servers accept in keywords.
pub(crate) fn is_atom_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() && !matches!(byte, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\')
}

fn validate_search_atom(value: &str) -> Result<String, MailJniError> {
    let value = value.trim();
    if value.is_empty() || value.bytes().any(|byte| !is_atom_byte(byte)) {
        return Err(MailJniError::InvalidRequest(
            "search keyword must be a non-empty IMAP atom".to_string(),
        ));
    }
    Ok(value.to_string())
}

pub(crate) fn sort_criteria_from_request(request: &SortRequest) -> Result<String, MailJniError> {
    if request.criteria.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "criteria must not be empty".to_string(),
        ));
    }
    validate_sort_charset(&request.charset)?;
    let mut values = Vec::new();
    if request.reverse {
        values.push("REVERSE".to_string());
    }
    values.extend(
        request
            .criteria
            .iter()
            .map(|criterion| match criterion {
                SortCriterion::Arrival => "ARRIVAL",
                SortCriterion::Cc => "CC",
                SortCriterion::Date => "DATE",
                SortCriterion::From => "FROM",
                SortCriterion::Size => "SIZE",
                SortCriterion::Subject => "SUBJECT",
                SortCriterion::To => "TO",
            })
            .map(ToOwned::to_owned),
    );
    Ok(values.join(" "))
}

pub(crate) fn validate_sort_charset(charset: &str) -> Result<(), MailJniError> {
    if charset.is_empty()
        || !charset
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(MailJniError::InvalidRequest(
            "charset must contain only ASCII letters, digits, '-' or '_'".to_string(),
        ));
    }
    Ok(())
}

pub(crate) const MAX_EXPANDED_UID_SET_VALUES: usize = 100_000;

pub(crate) fn validate_uid_set(uid_set: &str) -> Result<(), MailJniError> {
    if uid_set.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "uidSet must not be empty".to_string(),
        ));
    }
    if uid_set.trim() != uid_set {
        return Err(MailJniError::InvalidRequest(
            "uidSet must not contain whitespace".to_string(),
        ));
    }
    if !uid_set
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b',' || byte == b':' || byte == b'*')
    {
        return Err(MailJniError::InvalidRequest(
            "uidSet must contain only digits, ',', ':' or '*'".to_string(),
        ));
    }
    for part in uid_set.split(',') {
        validate_uid_set_part(part)?;
    }
    Ok(())
}

fn validate_uid_set_part(part: &str) -> Result<(), MailJniError> {
    if part.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "uidSet must not contain empty segments".to_string(),
        ));
    }
    if let Some((start, end)) = part.split_once(':') {
        if end.contains(':') {
            return Err(MailJniError::InvalidRequest(
                "uidSet range must contain exactly two endpoints".to_string(),
            ));
        }
        validate_uid_set_endpoint(start)?;
        validate_uid_set_endpoint(end)?;
    } else {
        validate_uid_set_endpoint(part)?;
    }
    Ok(())
}

fn validate_uid_set_endpoint(endpoint: &str) -> Result<(), MailJniError> {
    if endpoint == "*" {
        return Ok(());
    }
    let value = endpoint
        .parse::<u32>()
        .map_err(|_| MailJniError::InvalidRequest("uidSet contains invalid UID".to_string()))?;
    if value == 0 {
        return Err(MailJniError::InvalidRequest(
            "uidSet UIDs must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

/// Render UIDs as an IMAP sequence set, merging consecutive ones into ranges.
pub(crate) fn compact_uid_set(mut uids: Vec<u32>) -> String {
    uids.sort_unstable();
    uids.dedup();
    uids.chunk_by(|left, right| left.checked_add(1) == Some(*right))
        .filter_map(|run| Some((run.first()?, run.last()?)))
        .map(|(first, last)| {
            if first == last {
                first.to_string()
            } else {
                format!("{first}:{last}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn uid_set_difference(
    known_uid_set: &str,
    existing_uids: &[u32],
) -> Result<Vec<u32>, MailJniError> {
    let existing: std::collections::HashSet<u32> = existing_uids.iter().copied().collect();
    Ok(expand_uid_set_values(known_uid_set)?
        .into_iter()
        .filter(|uid| !existing.contains(uid))
        .collect())
}

pub(crate) fn expand_uid_set_values(uid_set: &str) -> Result<Vec<u32>, MailJniError> {
    validate_uid_set(uid_set)?;
    let mut values = std::collections::BTreeSet::new();
    for part in uid_set.split(',') {
        if part.contains('*') {
            continue;
        }
        if let Some((start, end)) = part.split_once(':') {
            let start = start.parse::<u32>().map_err(|_| {
                MailJniError::InvalidRequest("uidSet contains invalid UID".to_string())
            })?;
            let end = end.parse::<u32>().map_err(|_| {
                MailJniError::InvalidRequest("uidSet contains invalid UID".to_string())
            })?;
            for uid in start.min(end)..=start.max(end) {
                values.insert(uid);
                if values.len() > MAX_EXPANDED_UID_SET_VALUES {
                    return Err(MailJniError::InvalidRequest(format!(
                        "uidSet expands to more than {MAX_EXPANDED_UID_SET_VALUES} UIDs"
                    )));
                }
            }
        } else {
            let uid = part.parse::<u32>().map_err(|_| {
                MailJniError::InvalidRequest("uidSet contains invalid UID".to_string())
            })?;
            values.insert(uid);
            if values.len() > MAX_EXPANDED_UID_SET_VALUES {
                return Err(MailJniError::InvalidRequest(format!(
                    "uidSet expands to more than {MAX_EXPANDED_UID_SET_VALUES} UIDs"
                )));
            }
        }
    }
    Ok(values.into_iter().collect())
}

pub(crate) fn thread_algorithm_from_request(
    request: &ThreadRequest,
) -> Result<&'static str, MailJniError> {
    validate_sort_charset(&request.charset)?;
    Ok(match request.algorithm {
        ThreadAlgorithm::OrderedSubject => "ORDEREDSUBJECT",
        ThreadAlgorithm::References => "REFERENCES",
        ThreadAlgorithm::Refs => "REFS",
    })
}

pub(crate) fn parse_thread_response(raw: &str) -> Result<Vec<MessageThread>, MailJniError> {
    ThreadParser::new(raw).parse()
}

struct ThreadParser<'a> {
    bytes: &'a [u8],
    index: usize,
}

impl<'a> ThreadParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            index: 0,
        }
    }

    fn parse(mut self) -> Result<Vec<MessageThread>, MailJniError> {
        let mut roots = Vec::new();
        self.skip_ws();
        while !self.eof() {
            roots.push(self.parse_group()?);
            self.skip_ws();
        }
        Ok(roots)
    }

    fn parse_group(&mut self) -> Result<MessageThread, MailJniError> {
        self.expect_open()?;
        self.skip_ws();
        let uid = self.parse_number()?;
        let mut children = Vec::new();
        loop {
            self.skip_ws();
            if self.eof() {
                return Err(MailJniError::InvalidRequest(
                    "thread response ended before ')'".to_string(),
                ));
            }
            match self.peek() {
                b')' => {
                    self.index += 1;
                    break;
                }
                b'(' => children.push(self.parse_group()?),
                byte if byte.is_ascii_digit() => {
                    children.push(MessageThread {
                        uid: self.parse_number()?,
                        children: Vec::new(),
                    });
                }
                _ => {
                    return Err(MailJniError::InvalidRequest(
                        "thread response contains unexpected token".to_string(),
                    ));
                }
            }
        }
        Ok(MessageThread { uid, children })
    }

    fn parse_number(&mut self) -> Result<u32, MailJniError> {
        let start = self.index;
        while !self.eof() && self.peek().is_ascii_digit() {
            self.index += 1;
        }
        if start == self.index {
            return Err(MailJniError::InvalidRequest(
                "thread response expected uid".to_string(),
            ));
        }
        let value = std::str::from_utf8(&self.bytes[start..self.index])
            .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
        value
            .parse()
            .map_err(|e| MailJniError::InvalidRequest(format!("invalid thread uid: {e}")))
    }

    fn expect_open(&mut self) -> Result<(), MailJniError> {
        if self.eof() || self.peek() != b'(' {
            return Err(MailJniError::InvalidRequest(
                "thread response expected '('".to_string(),
            ));
        }
        self.index += 1;
        Ok(())
    }

    fn skip_ws(&mut self) {
        while !self.eof() && self.peek().is_ascii_whitespace() {
            self.index += 1;
        }
    }

    fn peek(&self) -> u8 {
        self.bytes[self.index]
    }

    fn eof(&self) -> bool {
        self.index >= self.bytes.len()
    }
}

fn push_legacy_search_query(keys: &mut Vec<SearchKey>, query: &str) {
    let trimmed = query.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "" | "ALL" => {}
        "SEEN" => keys.push(SearchKey::Seen),
        "UNSEEN" => keys.push(SearchKey::Unseen),
        "FLAGGED" => keys.push(SearchKey::Flagged),
        "UNFLAGGED" => keys.push(SearchKey::Unflagged),
        "DELETED" => keys.push(SearchKey::Deleted),
        "UNDELETED" => keys.push(SearchKey::Undeleted),
        "ANSWERED" => keys.push(SearchKey::Answered),
        "UNANSWERED" => keys.push(SearchKey::Unanswered),
        _ => keys.push(SearchKey::Text(trimmed.to_string())),
    }
}

fn non_empty_option(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}
