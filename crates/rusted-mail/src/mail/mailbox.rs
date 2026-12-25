//! Mailbox, quota, namespace, flag, and change-event parsing.

use super::*;

pub(crate) fn parse_flag(flag: &str) -> Flag {
    match flag.trim().to_ascii_lowercase().as_str() {
        "\\seen" | "seen" => Flag::Seen,
        "\\answered" | "answered" => Flag::Answered,
        "\\flagged" | "flagged" => Flag::Flagged,
        "\\deleted" | "deleted" => Flag::Deleted,
        "\\draft" | "draft" => Flag::Draft,
        "\\recent" | "recent" => Flag::Recent,
        other => Flag::Custom(other.to_string()),
    }
}

/// Reject flags that are not a keyword or `\`-prefixed atom (RFC 3501 §9), as
/// they are sent to the server verbatim.
pub(crate) fn validate_flag(flag: &str) -> Result<(), MailJniError> {
    let flag = flag.trim();
    let atom = flag.strip_prefix('\\').unwrap_or(flag);
    if atom.is_empty() || !atom.bytes().all(is_atom_byte) {
        return Err(MailJniError::InvalidRequest(
            "flag must be a non-empty IMAP atom".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn parse_mailbox_list(raw: &[u8]) -> Vec<MailboxInfo> {
    let raw = String::from_utf8_lossy(raw);
    let mut rest = raw.as_ref();
    let mut mailboxes = Vec::new();
    while !rest.is_empty() {
        let (line, tail) = rest.split_once('\n').unwrap_or((rest, ""));
        rest = tail;
        let line = line.trim_end_matches('\r');
        if !is_mailbox_list_line(line) {
            continue;
        }
        // The name may follow the line as a literal.
        let literal = trailing_literal_len(line).and_then(|len| rest.split_at_checked(len));
        if let Some((name, tail)) = literal {
            rest = tail;
            mailboxes.push(parse_mailbox_line(line, Some(name)));
        } else {
            mailboxes.push(parse_mailbox_line(line, None));
        }
    }
    mailboxes
}

fn trailing_literal_len(line: &str) -> Option<usize> {
    let (_, digits) = line.strip_suffix('}')?.rsplit_once(" {")?;
    digits.parse().ok()
}

fn is_mailbox_list_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("* LIST "))
        || trimmed
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("* LSUB "))
}

pub(crate) fn special_folders(mailboxes: &[MailboxInfo]) -> SpecialFolders {
    let mut folders = empty_special_folders();

    for mailbox in mailboxes {
        assign_special_folder(&mut folders, mailbox.special_use, &mailbox.name, true);
    }

    if folders.inbox.is_none()
        && let Some(inbox) = mailboxes
            .iter()
            .find(|mailbox| mailbox.name.eq_ignore_ascii_case("INBOX"))
    {
        folders.inbox = Some(inbox.name.clone());
    }

    for mailbox in mailboxes {
        assign_special_folder(
            &mut folders,
            special_use_from_mailbox_name(&mailbox.name),
            &mailbox.name,
            false,
        );
    }

    folders
}

fn empty_special_folders() -> SpecialFolders {
    SpecialFolders {
        inbox: None,
        sent: None,
        drafts: None,
        trash: None,
        archive: None,
        junk: None,
    }
}

fn assign_special_folder(
    folders: &mut SpecialFolders,
    special_use: Option<SpecialUse>,
    name: &str,
    overwrite: bool,
) {
    let Some(special_use) = special_use else {
        return;
    };
    let target = special_folder_slot(folders, special_use);
    if overwrite || target.is_none() {
        *target = Some(name.to_string());
    }
}

fn special_folder_slot(
    folders: &mut SpecialFolders,
    special_use: SpecialUse,
) -> &mut Option<String> {
    match special_use {
        SpecialUse::Inbox => &mut folders.inbox,
        SpecialUse::Sent => &mut folders.sent,
        SpecialUse::Drafts => &mut folders.drafts,
        SpecialUse::Trash => &mut folders.trash,
        SpecialUse::Archive => &mut folders.archive,
        SpecialUse::Junk => &mut folders.junk,
    }
}

pub(crate) fn special_folder_target(
    folders: &SpecialFolders,
    action: SpecialFolderAction,
) -> Option<&str> {
    match action {
        SpecialFolderAction::Archive => folders.archive.as_deref(),
        SpecialFolderAction::Drafts => folders.drafts.as_deref(),
        SpecialFolderAction::Sent => folders.sent.as_deref(),
        SpecialFolderAction::Spam => folders.junk.as_deref(),
        SpecialFolderAction::Trash => folders.trash.as_deref(),
    }
}

pub(crate) fn parse_mailbox_status(raw: &[u8], fallback_mailbox: &str) -> MailboxStats {
    let raw_string = String::from_utf8_lossy(raw).trim().to_string();
    let mailbox = status_mailbox_name(&raw_string).unwrap_or_else(|| fallback_mailbox.to_string());
    let mut stats = MailboxStats {
        mailbox,
        messages: None,
        recent: None,
        uid_next: None,
        uid_validity: None,
        unseen: None,
        highest_mod_seq: None,
        raw: raw_string.clone(),
    };

    // The item list comes last; the mailbox name may contain parentheses too.
    let Some(start) = raw_string.rfind('(') else {
        return stats;
    };
    let Some(end) = raw_string[start + 1..].find(')') else {
        return stats;
    };
    let values: Vec<_> = raw_string[start + 1..start + 1 + end]
        .split_whitespace()
        .collect();
    for [name, value] in values.as_chunks::<2>().0 {
        let Ok(value) = value.parse::<u64>() else {
            continue;
        };
        match name.to_ascii_uppercase().as_str() {
            "MESSAGES" => stats.messages = Some(value),
            "RECENT" => stats.recent = Some(value),
            "UIDNEXT" => stats.uid_next = Some(value),
            "UIDVALIDITY" => stats.uid_validity = Some(value),
            "UNSEEN" => stats.unseen = Some(value),
            "HIGHESTMODSEQ" => stats.highest_mod_seq = Some(value),
            _ => {}
        }
    }

    stats
}

pub(crate) fn parse_mailbox_quota(raw: &[u8], mailbox: &str) -> MailboxQuota {
    let raw_string = String::from_utf8_lossy(raw).trim().to_string();
    let line_count = raw_string.lines().count();
    let mut roots = Vec::with_capacity(line_count);
    let mut resources = Vec::new();

    for line in raw_string.lines().map(str::trim) {
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("* QUOTAROOT ") {
            roots.extend(parse_quota_roots(line));
        } else if upper.starts_with("* QUOTA ") {
            resources.extend(parse_quota_resources(line));
        }
    }

    MailboxQuota {
        mailbox: mailbox.to_string(),
        roots,
        resources,
        raw: raw_string,
    }
}

fn parse_quota_roots(line: &str) -> Vec<String> {
    let quoted = quoted_tokens(line);
    if quoted.len() > 1 {
        quoted.into_iter().skip(1).collect()
    } else {
        imap_response_tokens(line).into_iter().skip(3).collect()
    }
}

fn parse_quota_resources(line: &str) -> Vec<QuotaResource> {
    let Some(root) = quota_root_name(line) else {
        return Vec::new();
    };
    let Some(values) = parenthesized_value(line) else {
        return Vec::new();
    };
    values
        .split_whitespace()
        .collect::<Vec<_>>()
        .as_chunks::<3>()
        .0
        .iter()
        .filter_map(|chunk| quota_resource_from_chunk(&root, chunk))
        .collect()
}

fn quota_root_name(line: &str) -> Option<String> {
    quoted_tokens(line)
        .into_iter()
        .next()
        .or_else(|| imap_response_tokens(line).get(2).cloned())
}

fn parenthesized_value(line: &str) -> Option<&str> {
    let start = line.find('(')?;
    let end = line[start + 1..].find(')')?;
    Some(&line[start + 1..start + 1 + end])
}

fn quota_resource_from_chunk(
    root: &str,
    [name, usage, limit]: &[&str; 3],
) -> Option<QuotaResource> {
    Some(QuotaResource {
        root: root.to_string(),
        name: (*name).to_string(),
        usage: usage.parse().ok()?,
        limit: limit.parse().ok()?,
    })
}

pub(crate) fn parse_namespace(raw: &[u8]) -> ImapNamespace {
    let raw_string = String::from_utf8_lossy(raw).trim().to_string();
    let namespace_line = raw_string
        .lines()
        .map(str::trim)
        .find(|line| line.to_ascii_uppercase().starts_with("* NAMESPACE "))
        .unwrap_or("");
    let payload = namespace_line
        .strip_prefix("* NAMESPACE ")
        .or_else(|| namespace_line.strip_prefix("* namespace "))
        .unwrap_or(namespace_line);
    let groups = namespace_groups(payload);

    ImapNamespace {
        personal: groups
            .first()
            .map(|group| parse_namespace_entries(group))
            .unwrap_or_default(),
        other_users: groups
            .get(1)
            .map(|group| parse_namespace_entries(group))
            .unwrap_or_default(),
        shared: groups
            .get(2)
            .map(|group| parse_namespace_entries(group))
            .unwrap_or_default(),
        raw: raw_string,
    }
}

fn namespace_groups(payload: &str) -> Vec<String> {
    parenthesized_groups(payload)
}

fn parse_namespace_entries(group: &str) -> Vec<NamespaceEntry> {
    if group.trim().eq_ignore_ascii_case("NIL") || group.trim().is_empty() {
        return Vec::new();
    }
    let entries: Vec<_> = parenthesized_groups(group)
        .iter()
        .filter_map(|entry| namespace_entry_from_line(entry))
        .collect();
    fallback_namespace_entry(entries, group)
}

fn fallback_namespace_entry(mut entries: Vec<NamespaceEntry>, group: &str) -> Vec<NamespaceEntry> {
    if entries.is_empty()
        && let Some(entry) = namespace_entry_from_line(group)
    {
        entries.push(entry);
    }
    entries
}

fn parenthesized_groups(value: &str) -> Vec<String> {
    let mut scanner = ParenthesizedScanner::default();
    for ch in value.chars() {
        if let Some(group) = scanner.push(ch) {
            scanner.groups.push(group);
        }
    }
    scanner.groups
}

#[derive(Default)]
struct ParenthesizedScanner {
    groups: Vec<String>,
    current: String,
    depth: usize,
    in_quote: bool,
    escaped: bool,
}

impl ParenthesizedScanner {
    fn push(&mut self, ch: char) -> Option<String> {
        if self.consume_escape(ch) || self.start_escape(ch) || self.toggle_quote(ch) {
            return None;
        }
        if !self.in_quote && self.open_group(ch) {
            return None;
        }
        if !self.in_quote && ch == ')' {
            return self.close_group();
        }
        self.push_when_inside(ch);
        None
    }

    fn consume_escape(&mut self, ch: char) -> bool {
        if !self.escaped {
            return false;
        }
        self.push_when_inside(ch);
        self.escaped = false;
        true
    }

    fn start_escape(&mut self, ch: char) -> bool {
        if !(self.in_quote && ch == '\\') {
            return false;
        }
        self.push_when_inside(ch);
        self.escaped = true;
        true
    }

    fn toggle_quote(&mut self, ch: char) -> bool {
        if ch != '"' {
            return false;
        }
        self.push_when_inside(ch);
        self.in_quote = !self.in_quote;
        true
    }

    fn open_group(&mut self, ch: char) -> bool {
        if ch != '(' {
            return false;
        }
        if self.depth > 0 {
            self.current.push(ch);
        }
        self.depth += 1;
        true
    }

    fn close_group(&mut self) -> Option<String> {
        self.depth = self.depth.saturating_sub(1);
        if self.depth > 0 {
            self.current.push(')');
            None
        } else {
            Some(std::mem::take(&mut self.current))
        }
    }

    fn push_when_inside(&mut self, ch: char) {
        if self.depth > 0 {
            self.current.push(ch);
        }
    }
}

fn namespace_entry_from_line(line: &str) -> Option<NamespaceEntry> {
    let quoted = quoted_tokens(line);
    if quoted.len() >= 2 {
        return Some(NamespaceEntry {
            prefix: quoted[0].clone(),
            delimiter: Some(quoted[1].clone()),
        });
    }
    namespace_entry_from_tokens(&imap_response_tokens(line))
}

fn namespace_entry_from_tokens(tokens: &[String]) -> Option<NamespaceEntry> {
    let prefix = tokens.first()?.clone();
    let delimiter = tokens
        .get(1)
        .filter(|value| !value.eq_ignore_ascii_case("NIL"))
        .cloned();
    Some(NamespaceEntry { prefix, delimiter })
}

fn imap_response_tokens(line: &str) -> Vec<String> {
    let mut tokenizer = ImapTokenizer::default();
    for ch in line.chars() {
        tokenizer.push(ch);
    }
    tokenizer.finish()
}

#[derive(Default)]
struct ImapTokenizer {
    tokens: Vec<String>,
    current: String,
    in_quote: bool,
    escaped: bool,
    in_parens: bool,
}

impl ImapTokenizer {
    fn push(&mut self, ch: char) {
        if self.consume_escape(ch) || self.start_escape(ch) || self.toggle_quote(ch) {
            return;
        }
        if self.handle_paren(ch) || self.handle_space(ch) {
            return;
        }
        if !self.in_parens {
            self.current.push(ch);
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.flush_current();
        self.tokens
    }

    fn consume_escape(&mut self, ch: char) -> bool {
        if !self.escaped {
            return false;
        }
        self.current.push(ch);
        self.escaped = false;
        true
    }

    fn start_escape(&mut self, ch: char) -> bool {
        if !(self.in_quote && ch == '\\') {
            return false;
        }
        self.escaped = true;
        true
    }

    fn toggle_quote(&mut self, ch: char) -> bool {
        if ch != '"' {
            return false;
        }
        self.in_quote = !self.in_quote;
        true
    }

    fn handle_paren(&mut self, ch: char) -> bool {
        if self.in_quote || (ch != '(' && ch != ')') {
            return false;
        }
        self.in_parens = ch == '(';
        if ch == '(' {
            self.flush_current();
        }
        true
    }

    fn handle_space(&mut self, ch: char) -> bool {
        if self.in_quote || self.in_parens || !ch.is_whitespace() {
            return false;
        }
        self.flush_current();
        true
    }

    fn flush_current(&mut self) {
        if !self.current.is_empty() {
            self.tokens.push(std::mem::take(&mut self.current));
        }
    }
}

fn status_mailbox_name(line: &str) -> Option<String> {
    let status_line = line.lines().find(|line| {
        line.trim_start()
            .to_ascii_uppercase()
            .starts_with("* STATUS")
    })?;
    let status_index = status_line.to_ascii_uppercase().find("STATUS")?;
    let after_status = status_line[status_index + "STATUS".len()..].trim_start();
    if after_status.starts_with('{') {
        // A literal; the caller knows which mailbox it asked for.
        None
    } else if let Some(stripped) = after_status.strip_prefix('"') {
        let mut name = String::new();
        let mut escaped = false;
        for ch in stripped.chars() {
            if escaped {
                name.push(ch);
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                return Some(name);
            }
            name.push(ch);
        }
        None
    } else {
        after_status
            .split_whitespace()
            .next()
            .map(|value| value.trim_end_matches('(').to_string())
            .filter(|value| !value.is_empty())
    }
}

pub(crate) fn mailbox_change_event(raw: &[u8]) -> MailboxChangeEvent {
    let raw = String::from_utf8_lossy(raw).trim().to_string();
    let upper = raw.to_ascii_uppercase();
    let kind = if upper.contains(" EXISTS") || upper.ends_with(" EXISTS") {
        MailboxChangeKind::Exists
    } else if upper.contains(" EXPUNGE") || upper.ends_with(" EXPUNGE") {
        MailboxChangeKind::Expunge
    } else if upper.contains(" FETCH") || upper.ends_with(" FETCH") {
        MailboxChangeKind::Fetch
    } else if upper.contains(" RECENT") || upper.ends_with(" RECENT") {
        MailboxChangeKind::Recent
    } else {
        MailboxChangeKind::Other
    };
    MailboxChangeEvent { kind, raw }
}

pub(crate) fn xoauth2_initial_response(
    username: &str,
    access_token: &str,
) -> Result<String, MailJniError> {
    if username.as_bytes().contains(&0) || access_token.as_bytes().contains(&0) {
        return Err(MailJniError::InvalidRequest(
            "XOAUTH2 username and access token must not contain NUL".to_string(),
        ));
    }

    let payload = format!("user={username}\x01auth=Bearer {access_token}\x01\x01");
    Ok(base64::prelude::BASE64_STANDARD.encode(payload.as_bytes()))
}

/// Parse `"(" [flags] ")" SP (quoted-char / NIL) SP mailbox`, where the
/// mailbox name may be an atom, a quoted string or a literal.
fn parse_mailbox_line(line: &str, literal_name: Option<&str>) -> MailboxInfo {
    let attributes = mailbox_attributes(line);
    let after_attributes = line.split_once(')').map_or("", |(_, rest)| rest);
    let (delimiter, rest) = take_astring(after_attributes);
    let delimiter = delimiter.filter(|value| {
        !(value.eq_ignore_ascii_case("NIL") && !after_attributes.trim_start().starts_with('"'))
    });
    let name = literal_name
        .map(ToOwned::to_owned)
        .or_else(|| take_astring(rest).0)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| line.to_string());
    let special_use = attributes.iter().find_map(|attribute| {
        let normalized = attribute.trim_start_matches('\\').to_ascii_lowercase();
        match normalized.as_str() {
            "inbox" => Some(SpecialUse::Inbox),
            "sent" | "sentmail" => Some(SpecialUse::Sent),
            "drafts" => Some(SpecialUse::Drafts),
            "trash" => Some(SpecialUse::Trash),
            "archive" | "all" | "allmail" => Some(SpecialUse::Archive),
            "junk" | "spam" => Some(SpecialUse::Junk),
            _ => None,
        }
    });

    MailboxInfo {
        name,
        raw: line.to_string(),
        delimiter,
        attributes,
        special_use,
    }
}

/// Split the next atom or (unescaped) quoted string off `input`.
fn take_astring(input: &str) -> (Option<String>, &str) {
    let input = input.trim_start();
    let Some(quoted) = input.strip_prefix('"') else {
        let end = input.find(char::is_whitespace).unwrap_or(input.len());
        let (atom, rest) = input.split_at(end);
        return ((!atom.is_empty()).then(|| atom.to_string()), rest);
    };
    let mut value = String::new();
    let mut chars = quoted.char_indices();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '"' => return (Some(value), &quoted[index + 1..]),
            '\\' => value.extend(chars.next().map(|(_, escaped)| escaped)),
            _ => value.push(ch),
        }
    }
    (None, "")
}

fn special_use_from_mailbox_name(name: &str) -> Option<SpecialUse> {
    let normalized: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect();
    match normalized.as_str() {
        "inbox" => Some(SpecialUse::Inbox),
        "sent" | "sentmail" | "sentmessages" => Some(SpecialUse::Sent),
        "draft" | "drafts" => Some(SpecialUse::Drafts),
        "trash" | "bin" | "deleted" | "deleteditems" => Some(SpecialUse::Trash),
        "archive" | "archives" | "all" | "allmail" => Some(SpecialUse::Archive),
        "junk" | "junkemail" | "spam" => Some(SpecialUse::Junk),
        value if value.ends_with("sentmail") => Some(SpecialUse::Sent),
        value if value.ends_with("drafts") => Some(SpecialUse::Drafts),
        value if value.ends_with("trash") || value.ends_with("deleteditems") => {
            Some(SpecialUse::Trash)
        }
        value if value.ends_with("archive") || value.ends_with("allmail") => {
            Some(SpecialUse::Archive)
        }
        value if value.ends_with("junkemail") || value.ends_with("spam") => Some(SpecialUse::Junk),
        _ => None,
    }
}

fn quoted_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_quote && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            if in_quote {
                tokens.push(std::mem::take(&mut current));
            }
            in_quote = !in_quote;
            continue;
        }
        if in_quote {
            current.push(ch);
        }
    }

    tokens
}

fn mailbox_attributes(line: &str) -> Vec<String> {
    let Some(start) = line.find('(') else {
        return Vec::new();
    };
    let Some(end) = line[start + 1..].find(')') else {
        return Vec::new();
    };
    line[start + 1..start + 1 + end]
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect()
}
