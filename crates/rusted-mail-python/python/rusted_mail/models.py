"""Typed request and result models for Rusted Mail."""

from __future__ import annotations

import base64
import json
import types
from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any, TypeVar, Union, cast, get_args, get_origin, get_type_hints

from . import _rusted_mail as _native
from .errors import _native_value


class TlsMode(str, Enum):
    """TLS behavior for an IMAP or SMTP endpoint."""

    TLS = "TLS"
    START_TLS = "START_TLS"


class Pop3TlsMode(str, Enum):
    """TLS behavior for a POP3 endpoint."""

    TLS = "TLS"
    START_TLS = "START_TLS"
    PLAIN_TEXT = "PLAIN_TEXT"


@dataclass(frozen=True, slots=True)
class PasswordCredentials:
    """Password or application-password credentials."""

    secret: str = field(repr=False)

    def _as_native(self) -> Any:
        return _native_value(lambda: _native.Credentials.password(self.secret))


@dataclass(frozen=True, slots=True)
class OAuthCredentials:
    """OAuth bearer-token credentials."""

    access_token: str = field(repr=False)

    def _as_native(self) -> Any:
        return _native_value(lambda: _native.Credentials.oauth(self.access_token))


Credentials = PasswordCredentials | OAuthCredentials


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Connection settings for an IMAP or SMTP server."""

    host: str
    port: int
    tls_mode: TlsMode = TlsMode.TLS
    timeout_seconds: float = 30.0

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.ServerConfig(
                self.host, self.port, self.tls_mode.value, self.timeout_seconds
            )
        )


@dataclass(frozen=True, slots=True)
class AccountConfig:
    """Typed IMAP and optional SMTP account configuration."""

    email: str
    credentials: Credentials = field(repr=False)
    imap: ServerConfig
    username: str | None = None
    smtp: ServerConfig | None = None

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.AccountConfig(
                self.email,
                self.credentials._as_native(),
                self.imap._as_native(),
                self.username,
                None if self.smtp is None else self.smtp._as_native(),
            )
        )


@dataclass(frozen=True, slots=True)
class Pop3ServerConfig:
    """Connection settings for a POP3 server."""

    host: str
    port: int = 995
    tls_mode: Pop3TlsMode = Pop3TlsMode.TLS
    timeout_seconds: float = 30.0

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.Pop3ServerConfig(
                self.host, self.port, self.tls_mode.value, self.timeout_seconds
            )
        )


@dataclass(frozen=True, slots=True)
class Pop3AccountConfig:
    """Configuration for a POP3 USER/PASS mailbox session."""

    email: str
    credentials: Credentials = field(repr=False)
    server: Pop3ServerConfig
    username: str | None = None

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.Pop3AccountConfig(
                self.email,
                self.credentials._as_native(),
                self.server._as_native(),
                self.username,
            )
        )


@dataclass(frozen=True, slots=True)
class JmapAccountConfig:
    """Configuration for JMAP session discovery and authentication."""

    url: str
    credentials: Credentials = field(repr=False)
    username: str | None = None
    timeout_seconds: float = 30.0
    trusted_hosts: tuple[str, ...] = ()
    default_account_id: str | None = None

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.JmapAccountConfig(
                self.url,
                self.credentials._as_native(),
                self.username,
                self.timeout_seconds,
                list(self.trusted_hosts),
                self.default_account_id,
            )
        )


@dataclass(frozen=True, slots=True)
class FetchOptions:
    """Options for fetching IMAP message summaries."""

    uid_set: str = "1:*"
    mailbox: str = "INBOX"
    limit: int = 50
    include_preview: bool = True

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.FetchOptions(
                self.uid_set, self.mailbox, self.limit, self.include_preview
            )
        )


class CryptoKeyFormat(str, Enum):
    """Encoding used for supplied certificate or key material."""

    PEM = "PEM"
    DER_BASE64 = "DER_BASE64"
    ARMORED = "ARMORED"


@dataclass(frozen=True, slots=True)
class CryptoKeyMaterial:
    """Certificate or key material supplied to a crypto operation."""

    format: CryptoKeyFormat
    value: str = field(repr=False)
    passphrase: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class CryptoVerificationOptions:
    """Signature verification keys and enforcement policy."""

    materials: tuple[CryptoKeyMaterial, ...] = ()
    trusted_signer_ids: tuple[str, ...] = ()
    rejected_signer_ids: tuple[str, ...] = ()
    require_signed: bool = False
    require_valid_signature: bool = False
    require_trusted_signer: bool = False


@dataclass(frozen=True, slots=True)
class CryptoDecryptionOptions:
    """Private key material available while parsing a message."""

    materials: tuple[CryptoKeyMaterial, ...] = ()


@dataclass(frozen=True, slots=True)
class BodyOptions:
    """Options for fetching a parsed IMAP message body."""

    mailbox: str = "INBOX"
    mark_seen: bool = False
    include_raw: bool = False
    crypto_verification: CryptoVerificationOptions | None = None
    crypto_decryption: CryptoDecryptionOptions | None = None

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.BodyOptions(self.mailbox, self.mark_seen, self.include_raw)
        )


@dataclass(frozen=True, slots=True)
class SearchOptions:
    """Structured IMAP search criteria."""

    mailbox: str = "INBOX"
    query: str = ""
    from_: str | None = None
    to: str | None = None
    subject: str | None = None
    text: str | None = None
    seen: bool | None = None
    body: str | None = None
    flagged: bool | None = None
    deleted: bool | None = None
    answered: bool | None = None
    since: str | None = None
    before: str | None = None
    on: str | None = None
    sent_since: str | None = None
    sent_before: str | None = None
    sent_on: str | None = None
    larger: int | None = None
    smaller: int | None = None
    keywords: tuple[str, ...] = ()
    unkeywords: tuple[str, ...] = ()

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.SearchOptions(
                self.mailbox,
                self.query,
                self.from_,
                self.to,
                self.subject,
                self.text,
                self.seen,
            )
        )


class SortCriterion(str, Enum):
    """IMAP SORT criterion."""

    ARRIVAL = "ARRIVAL"
    CC = "CC"
    DATE = "DATE"
    FROM = "FROM"
    SIZE = "SIZE"
    SUBJECT = "SUBJECT"
    TO = "TO"


class ThreadAlgorithm(str, Enum):
    """IMAP THREAD algorithm."""

    ORDERED_SUBJECT = "ORDERED_SUBJECT"
    REFERENCES = "REFERENCES"
    REFS = "REFS"


@dataclass(frozen=True, slots=True)
class SortOptions:
    """Structured IMAP search plus server-side sort settings."""

    search: SearchOptions = field(default_factory=SearchOptions)
    criteria: tuple[SortCriterion, ...] = (SortCriterion.DATE,)
    reverse: bool = False
    charset: str = "UTF-8"


@dataclass(frozen=True, slots=True)
class ThreadOptions:
    """Structured IMAP search plus server-side threading settings."""

    search: SearchOptions = field(default_factory=SearchOptions)
    algorithm: ThreadAlgorithm = ThreadAlgorithm.REFERENCES
    charset: str = "UTF-8"


@dataclass(frozen=True, slots=True)
class SyncOptions:
    """Known mailbox state used for incremental synchronization."""

    mailbox: str = "INBOX"
    known_uid_validity: int | None = None
    last_uid: int | None = None
    last_mod_seq: int | None = None
    known_uid_set: str = ""


@dataclass(frozen=True, slots=True)
class AttachmentChunkOptions:
    """One decoded-byte range of an attachment."""

    mailbox: str = "INBOX"
    mark_seen: bool = False
    offset: int = 0
    length: int = 256 * 1024


@dataclass(frozen=True, slots=True)
class IdleOptions:
    """Bounds for one IMAP IDLE wait."""

    mailbox: str = "INBOX"
    timeout_ms: int = 60_000
    max_events: int = 20


@dataclass(frozen=True, slots=True)
class MessageSet:
    """An IMAP UID-set expression scoped to one mailbox."""

    mailbox: str
    uid_set: str

    def _as_native(self) -> Any:
        return _native_value(lambda: _native.MessageSet(self.mailbox, self.uid_set))


@dataclass(frozen=True, slots=True)
class JmapEmailQuery:
    """Filters for querying JMAP email identifiers."""

    in_mailbox: str | None = None
    text: str | None = None
    from_: str | None = None
    to: str | None = None
    subject: str | None = None
    body: str | None = None
    has_keyword: str | None = None
    not_keyword: str | None = None
    has_attachment: bool | None = None
    after: int | None = None
    before: int | None = None
    min_size: int | None = None
    max_size: int | None = None
    sort: tuple[JmapEmailSort, ...] = ()
    descending: bool = False
    position: int | None = None
    limit: int | None = None
    calculate_total: bool = False

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.JmapEmailQuery(
                self.in_mailbox,
                self.text,
                self.from_,
                self.to,
                self.subject,
                self.has_attachment,
            )
        )


class JmapEmailSort(str, Enum):
    """Server-side ordering for JMAP email queries."""

    RECEIVED_AT = "RECEIVED_AT"
    SENT_AT = "SENT_AT"
    FROM = "FROM"
    TO = "TO"
    SUBJECT = "SUBJECT"
    SIZE = "SIZE"


@dataclass(frozen=True, slots=True)
class JmapMailboxQuery:
    """Filters for listing JMAP mailboxes."""

    role: str | None = None
    name: str | None = None
    parent_id: str | None = None
    is_subscribed: bool | None = None
    sort_by_name: bool = False


@dataclass(frozen=True, slots=True)
class JmapEmailImport:
    """A Base64-encoded RFC 5322 message to import into JMAP."""

    raw_base64: str = field(repr=False)
    mailbox_ids: tuple[str, ...]
    keywords: tuple[str, ...] = ()
    received_at: int | None = None

    @classmethod
    def from_bytes(
        cls,
        raw: bytes,
        mailbox_ids: tuple[str, ...],
        *,
        keywords: tuple[str, ...] = (),
        received_at: int | None = None,
    ) -> JmapEmailImport:
        """Create an import request from raw RFC 5322 bytes."""
        return cls(
            base64.b64encode(raw).decode("ascii"),
            mailbox_ids,
            keywords,
            received_at,
        )


@dataclass(frozen=True, slots=True)
class Attachment:
    """An outgoing in-memory or path-backed MIME attachment."""

    filename: str
    content_type: str
    content: bytes | None = field(default=None, repr=False)
    path: Path | None = None
    content_id: str | None = None

    def __post_init__(self) -> None:
        if (self.content is None) == (self.path is None):
            raise ValueError("exactly one of content or path is required")

    @classmethod
    def from_bytes(
        cls,
        filename: str,
        content_type: str,
        content: bytes,
        *,
        content_id: str | None = None,
    ) -> Attachment:
        """Create an attachment from bytes."""
        return cls(filename, content_type, content=content, content_id=content_id)

    @classmethod
    def from_path(
        cls,
        filename: str,
        content_type: str,
        path: str | Path,
        *,
        content_id: str | None = None,
    ) -> Attachment:
        """Create an attachment backed by a filesystem path."""
        return cls(filename, content_type, path=Path(path), content_id=content_id)

    def _as_native(self) -> Any:
        content = self.content
        if content is not None:
            return _native_value(
                lambda: _native.Attachment.from_bytes(
                    self.filename, self.content_type, content, self.content_id
                )
            )
        path = self.path
        assert path is not None
        return _native_value(
            lambda: _native.Attachment.from_path(
                self.filename, str(self.content_type), path, self.content_id
            )
        )


@dataclass(frozen=True, slots=True)
class HeaderEntry:
    """Additional outbound message header."""

    name: str
    value: str


class MessagePriority(str, Enum):
    """Outbound message priority."""

    HIGH = "HIGH"
    NORMAL = "NORMAL"
    LOW = "LOW"


class OutboundCryptoMode(str, Enum):
    """Requested outbound cryptographic operation."""

    SIGN = "SIGN"
    ENCRYPT = "ENCRYPT"
    SIGN_AND_ENCRYPT = "SIGN_AND_ENCRYPT"


@dataclass(frozen=True, slots=True)
class CryptoRecipient:
    """Encryption material for one outbound recipient."""

    material: CryptoKeyMaterial


@dataclass(frozen=True, slots=True)
class CryptoSigner:
    """Signing material for an outbound message."""

    private_material: CryptoKeyMaterial
    public_material: CryptoKeyMaterial | None = None


@dataclass(frozen=True, slots=True)
class OutboundCrypto:
    """S/MIME or OpenPGP controls for an outbound message."""

    protocol: CryptoProtocol
    mode: OutboundCryptoMode
    signer: CryptoSigner | None = None
    recipients: tuple[CryptoRecipient, ...] = ()
    detached_signature: bool = False


@dataclass(frozen=True, slots=True)
class Message:
    """A typed outgoing email message."""

    to: tuple[str, ...]
    subject: str
    text: str | None = None
    html: str | None = None
    from_: str | None = None
    cc: tuple[str, ...] = ()
    bcc: tuple[str, ...] = ()
    reply_to: tuple[str, ...] = ()
    attachments: tuple[Attachment, ...] = ()
    message_id: str | None = None
    in_reply_to: str | None = None
    references: tuple[str, ...] = ()
    priority: MessagePriority | None = None
    headers: tuple[HeaderEntry, ...] = ()
    crypto: OutboundCrypto | None = None

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.Message(
                list(self.to),
                self.subject,
                self.text,
                self.html,
                self.from_,
                list(self.cc),
                list(self.bcc),
                list(self.reply_to),
                [attachment._as_native() for attachment in self.attachments],
            )
        )


@dataclass(frozen=True, slots=True)
class ReplyMessage:
    """An SMTP reply with derived threading headers."""

    original_message_id: str
    to: tuple[str, ...]
    subject: str
    original_references: tuple[str, ...] = ()
    text: str | None = None
    html: str | None = None
    from_: str | None = None
    cc: tuple[str, ...] = ()
    bcc: tuple[str, ...] = ()
    reply_to: tuple[str, ...] = ()
    message_id: str | None = None
    priority: MessagePriority | None = None
    headers: tuple[HeaderEntry, ...] = ()
    attachments: tuple[Attachment, ...] = ()
    crypto: OutboundCrypto | None = None


@dataclass(frozen=True, slots=True)
class ForwardMessage:
    """An SMTP forward with a derived forwarded subject."""

    original_subject: str
    to: tuple[str, ...]
    text: str | None = None
    html: str | None = None
    from_: str | None = None
    cc: tuple[str, ...] = ()
    bcc: tuple[str, ...] = ()
    reply_to: tuple[str, ...] = ()
    message_id: str | None = None
    priority: MessagePriority | None = None
    headers: tuple[HeaderEntry, ...] = ()
    attachments: tuple[Attachment, ...] = ()
    crypto: OutboundCrypto | None = None


class ProviderDiscoverySource(str, Enum):
    """Source used to discover a provider configuration."""

    BUILT_IN_PRESET = "BUILT_IN_PRESET"
    THUNDERBIRD_AUTOCONFIG = "THUNDERBIRD_AUTOCONFIG"
    THUNDERBIRD_ISPDB = "THUNDERBIRD_ISPDB"
    DNS_SRV = "DNS_SRV"
    HOST_PROBE = "HOST_PROBE"


class SpecialUse(str, Enum):
    """Well-known mailbox role."""

    INBOX = "INBOX"
    SENT = "SENT"
    DRAFTS = "DRAFTS"
    TRASH = "TRASH"
    ARCHIVE = "ARCHIVE"
    JUNK = "JUNK"


class CryptoProtocol(str, Enum):
    """Message-level cryptographic protocol."""

    SMIME = "SMIME"
    OPENPGP = "OPENPGP"


class CryptoSignatureStatus(str, Enum):
    """Cryptographic signature result."""

    NOT_SIGNED = "NOT_SIGNED"
    VALID = "VALID"
    INVALID = "INVALID"
    UNKNOWN_KEY = "UNKNOWN_KEY"
    UNSUPPORTED = "UNSUPPORTED"


class CryptoTrustStatus(str, Enum):
    """Signer trust classification."""

    NOT_SIGNED = "NOT_SIGNED"
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"
    UNVERIFIED = "UNVERIFIED"


class CryptoPolicyStatus(str, Enum):
    """Configured signature-policy result."""

    NOT_CONFIGURED = "NOT_CONFIGURED"
    SATISFIED = "SATISFIED"
    FAILED = "FAILED"


@dataclass(frozen=True, slots=True)
class ProviderDiscovery:
    """Discovered IMAP and SMTP endpoints for a mail provider."""

    provider: str
    domains: tuple[str, ...]
    imap: ServerConfig
    smtp: ServerConfig
    auth_notes: str
    source: ProviderDiscoverySource


@dataclass(frozen=True, slots=True)
class MailboxInfo:
    """An IMAP mailbox returned by a LIST operation."""

    name: str
    raw: str
    delimiter: str | None
    attributes: tuple[str, ...]
    special_use: SpecialUse | None


@dataclass(frozen=True, slots=True)
class SpecialFolders:
    """Best-effort mapping of well-known mailbox roles to names."""

    inbox: str | None
    sent: str | None
    drafts: str | None
    trash: str | None
    archive: str | None
    junk: str | None


@dataclass(frozen=True, slots=True)
class MailboxStatus:
    """The result of selecting an IMAP mailbox."""

    mailbox: str
    read_only: bool


@dataclass(frozen=True, slots=True)
class MailboxStats:
    """IMAP STATUS counters and synchronization identifiers."""

    mailbox: str
    messages: int | None
    recent: int | None
    uid_next: int | None
    uid_validity: int | None
    unseen: int | None
    highest_mod_seq: int | None
    raw: str


@dataclass(frozen=True, slots=True)
class QuotaResource:
    """One IMAP QUOTA resource usage and limit."""

    root: str
    name: str
    usage: int
    limit: int


@dataclass(frozen=True, slots=True)
class MailboxQuota:
    """IMAP quota roots and resource limits for a mailbox."""

    mailbox: str
    roots: tuple[str, ...]
    resources: tuple[QuotaResource, ...]
    raw: str


@dataclass(frozen=True, slots=True)
class NamespaceEntry:
    """One IMAP namespace prefix and hierarchy delimiter."""

    prefix: str
    delimiter: str | None


@dataclass(frozen=True, slots=True)
class ImapNamespace:
    """Personal, other-user, and shared IMAP namespaces."""

    personal: tuple[NamespaceEntry, ...]
    other_users: tuple[NamespaceEntry, ...]
    shared: tuple[NamespaceEntry, ...]
    raw: str


@dataclass(frozen=True, slots=True)
class SyncResult:
    """Incremental IMAP synchronization result."""

    mailbox: str
    uid_validity: int | None
    uid_next: int | None
    highest_mod_seq: int | None
    requires_full_resync: bool
    new_uids: tuple[int, ...]
    changed_uids: tuple[int, ...]
    vanished_uids: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ImapCapabilities:
    """Typed feature flags advertised by an IMAP server."""

    imap4rev1: bool
    imap4rev2: bool
    starttls: bool
    login_disabled: bool
    idle: bool
    namespace: bool
    quota: bool
    sort: bool
    thread: bool
    unselect: bool
    condstore: bool
    qresync: bool
    move_ext: bool
    uidplus: bool
    literal_plus: bool
    literal_minus: bool
    enable: bool
    compress_deflate: bool
    auth_plain: bool
    auth_login: bool
    auth_xoauth2: bool
    auth_oauthbearer: bool


@dataclass(frozen=True, slots=True)
class MessageCryptoStatus:
    """Message encryption, signature, trust, and policy results."""

    protocol: CryptoProtocol | None
    signed: bool
    encrypted: bool
    signature_status: CryptoSignatureStatus
    trust_status: CryptoTrustStatus
    policy_status: CryptoPolicyStatus
    signer_ids: tuple[str, ...]
    errors: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class MessageHeader:
    """A parsed message header name and unfolded value."""

    name: str
    value: str


@dataclass(frozen=True, slots=True)
class AttachmentInfo:
    """Metadata for one MIME attachment."""

    index: int
    filename: str | None
    content_type: str | None
    content_id: str | None
    size: int
    inline: bool


@dataclass(frozen=True, slots=True)
class AttachmentData:
    """Fetched attachment metadata and base64-encoded content."""

    uid: int
    index: int
    filename: str | None
    content_type: str | None
    content_id: str | None
    size: int
    inline: bool
    base64: str

    @property
    def content(self) -> bytes:
        """Decode and return the attachment content."""
        return base64.b64decode(self.base64, validate=True)


@dataclass(frozen=True, slots=True)
class AttachmentChunk:
    """One independently decodable attachment chunk."""

    uid: int
    index: int
    filename: str | None
    content_type: str | None
    content_id: str | None
    size: int
    inline: bool
    offset: int
    length: int
    eof: bool
    base64: str

    @property
    def content(self) -> bytes:
        """Decode and return this chunk's bytes."""
        return base64.b64decode(self.base64, validate=True)


@dataclass(frozen=True, slots=True)
class MessageThread:
    """One node in an IMAP THREAD result."""

    uid: int
    children: tuple[MessageThread, ...]


class MailboxChangeKind(str, Enum):
    """Kind of untagged IMAP mailbox change."""

    EXISTS = "EXISTS"
    EXPUNGE = "EXPUNGE"
    FETCH = "FETCH"
    RECENT = "RECENT"
    OTHER = "OTHER"


@dataclass(frozen=True, slots=True)
class MailboxChangeEvent:
    """One untagged IMAP mailbox event."""

    kind: MailboxChangeKind
    raw: str


@dataclass(frozen=True, slots=True)
class MailboxChanges:
    """Events collected by one bounded IMAP IDLE wait."""

    mailbox: str
    timed_out: bool
    events: tuple[MailboxChangeEvent, ...]


@dataclass(frozen=True, slots=True)
class MessageSummary:
    """A lightweight parsed message returned by an IMAP fetch."""

    seq: int
    uid: int | None
    flags: tuple[str, ...]
    seen: bool
    answered: bool
    flagged: bool
    deleted: bool
    draft: bool
    size: int | None
    internal_date: str | None
    subject: str | None
    from_: str | None
    to: tuple[str, ...]
    cc: tuple[str, ...]
    reply_to: tuple[str, ...]
    message_id: str | None
    headers: tuple[MessageHeader, ...]
    list_unsubscribe: tuple[str, ...]
    list_unsubscribe_post: str | None
    date: str | None
    preview: str | None
    attachment_count: int
    crypto: MessageCryptoStatus


@dataclass(frozen=True, slots=True)
class MessageBody:
    """A parsed message body, headers, and attachment metadata."""

    uid: int
    subject: str | None
    from_: str | None
    to: tuple[str, ...]
    cc: tuple[str, ...]
    reply_to: tuple[str, ...]
    message_id: str | None
    in_reply_to: tuple[str, ...]
    references: tuple[str, ...]
    headers: tuple[MessageHeader, ...]
    list_unsubscribe: tuple[str, ...]
    list_unsubscribe_post: str | None
    date: str | None
    text: str | None
    html: str | None
    text_parts: tuple[str, ...]
    html_parts: tuple[str, ...]
    attachments: tuple[AttachmentInfo, ...]
    crypto: MessageCryptoStatus
    raw: str


@dataclass(frozen=True, slots=True)
class Pop3Capabilities:
    """Capabilities advertised by a POP3 server."""

    entries: tuple[str, ...]
    uidl: bool
    top: bool
    user: bool
    starttls: bool


@dataclass(frozen=True, slots=True)
class Pop3MailboxStatus:
    """POP3 mailbox message and octet totals."""

    message_count: int
    total_octets: int


@dataclass(frozen=True, slots=True)
class Pop3MessageInfo:
    """Sequence number, size, and optional UIDL for one POP3 message."""

    sequence_number: int
    octets: int
    unique_id: str | None


@dataclass(frozen=True, slots=True)
class Pop3Message:
    """A POP3 message with session metadata and parsed MIME content."""

    info: Pop3MessageInfo
    body: MessageBody


@dataclass(frozen=True, slots=True)
class CopyResult:
    """The server response from copying IMAP messages."""

    target_mailbox: str
    copied: bool
    response: str


@dataclass(frozen=True, slots=True)
class SendResult:
    """The SMTP acceptance result for an outgoing message."""

    accepted: bool
    response: str


@dataclass(frozen=True, slots=True)
class SendAndSaveResult:
    """Combined SMTP delivery and Sent-folder append result."""

    accepted: bool
    smtp_response: str
    sent_mailbox: str
    appended: bool
    append_response: str


@dataclass(frozen=True, slots=True)
class SaveDraftResult:
    """Result of appending a message to the Drafts mailbox."""

    mailbox: str
    appended: bool
    response: str


@dataclass(frozen=True, slots=True)
class JmapAccountInfo:
    """One account advertised by a JMAP session resource."""

    id: str
    name: str
    is_personal: bool
    is_read_only: bool
    capabilities: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class JmapSessionInfo:
    """Resolved JMAP URLs, capabilities, and accounts."""

    session_id: int
    username: str
    session_url: str
    default_account_id: str
    state: str
    api_url: str
    download_url: str
    upload_url: str
    event_source_url: str
    capabilities: tuple[str, ...]
    accounts: tuple[JmapAccountInfo, ...]


@dataclass(frozen=True, slots=True)
class JmapMailboxRights:
    """Effective JMAP permissions for a mailbox."""

    may_read_items: bool
    may_add_items: bool
    may_remove_items: bool
    may_set_seen: bool
    may_set_keywords: bool
    may_create_child: bool
    may_rename: bool
    may_delete: bool
    may_submit: bool


@dataclass(frozen=True, slots=True)
class JmapMailbox:
    """A JMAP mailbox and its message/thread counters."""

    id: str
    name: str | None
    parent_id: str | None
    role: str | None
    sort_order: int
    total_emails: int
    unread_emails: int
    total_threads: int
    unread_threads: int
    is_subscribed: bool
    rights: JmapMailboxRights | None


@dataclass(frozen=True, slots=True)
class JmapQueryResult:
    """Ordered email identifiers and state from a JMAP query."""

    account_id: str
    query_state: str
    can_calculate_changes: bool
    position: int
    total: int | None
    limit: int | None
    ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class JmapEmailAddress:
    """A named JMAP email address."""

    name: str | None
    email: str


@dataclass(frozen=True, slots=True)
class JmapEmailBodyPart:
    """Metadata for a JMAP MIME body part or attachment."""

    part_id: str | None
    blob_id: str | None
    size: int
    name: str | None
    content_type: str | None
    charset: str | None
    disposition: str | None
    content_id: str | None


@dataclass(frozen=True, slots=True)
class JmapEmail:
    """A typed JMAP Email object."""

    id: str
    blob_id: str | None
    thread_id: str | None
    mailbox_ids: tuple[str, ...]
    keywords: tuple[str, ...]
    size: int
    received_at: int | None
    sent_at: int | None
    message_id: tuple[str, ...]
    in_reply_to: tuple[str, ...]
    references: tuple[str, ...]
    from_: tuple[JmapEmailAddress, ...]
    to: tuple[JmapEmailAddress, ...]
    cc: tuple[JmapEmailAddress, ...]
    bcc: tuple[JmapEmailAddress, ...]
    reply_to: tuple[JmapEmailAddress, ...]
    subject: str | None
    preview: str | None
    has_attachment: bool
    text_body: tuple[JmapEmailBodyPart, ...]
    html_body: tuple[JmapEmailBodyPart, ...]
    attachments: tuple[JmapEmailBodyPart, ...]


T = TypeVar("T")


def _wire_name(name: str) -> str:
    if name.endswith("_"):
        return name[:-1]
    head, *tail = name.split("_")
    return head + "".join(part.capitalize() for part in tail)


def _to_wire(value: Any) -> Any:
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, tuple | list):
        sequence = cast(tuple[Any, ...] | list[Any], value)
        return [_to_wire(item) for item in sequence]
    if isinstance(value, dict):
        mapping = cast(dict[Any, Any], value)
        return {str(key): _to_wire(item) for key, item in mapping.items()}
    if isinstance(value, Attachment):
        content = value.content
        return {
            "filename": value.filename,
            "contentType": value.content_type,
            "contentId": value.content_id,
            "inline": value.content_id is not None,
            "base64": (
                None if content is None else base64.b64encode(content).decode("ascii")
            ),
            "path": None if value.path is None else str(value.path),
        }
    if isinstance(value, SortOptions):
        result = cast(dict[str, Any], _to_wire(value.search))
        result.update(
            criteria=_to_wire(value.criteria),
            reverse=value.reverse,
            charset=value.charset,
        )
        return result
    if isinstance(value, ThreadOptions):
        result = cast(dict[str, Any], _to_wire(value.search))
        result.update(algorithm=value.algorithm.value, charset=value.charset)
        return result
    if is_dataclass(value):
        return {
            _wire_name(item.name): _to_wire(getattr(value, item.name))
            for item in fields(value)
        }
    raise TypeError(f"unsupported request value: {type(value).__name__}")


def _request_json(value: Any) -> str:
    return json.dumps(_to_wire(value), separators=(",", ":"))


def _convert(annotation: Any, value: Any) -> Any:
    if value is None:
        return None
    origin = get_origin(annotation)
    args = get_args(annotation)
    if origin in (Union, types.UnionType):
        target = next((item for item in args if item is not type(None)), Any)
        return _convert(target, value)
    if origin is tuple:
        target = args[0] if args else Any
        return tuple(_convert(target, item) for item in value)
    if origin is list:
        target = args[0] if args else Any
        return [_convert(target, item) for item in value]
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        return annotation(value)
    if isinstance(annotation, type) and is_dataclass(annotation):
        return _from_mapping(annotation, value)
    return value


def _from_mapping(model: type[T], value: dict[str, Any]) -> T:
    if model is ServerConfig:
        tls_modes = {"tls": TlsMode.TLS, "startTls": TlsMode.START_TLS}
        return model(  # type: ignore[return-value]
            host=value["host"],
            port=value["port"],
            tls_mode=tls_modes[value["tls"]],
            timeout_seconds=value["timeoutMs"] / 1_000,
        )
    hints = get_type_hints(model)
    return model(
        **{
            item.name: _convert(hints[item.name], value[_wire_name(item.name)])
            for item in fields(cast(Any, model))
        }
    )


def _decode(model: type[T], payload: str) -> T:
    return _convert(model, json.loads(payload))


def _decode_many(model: type[T], payload: str) -> tuple[T, ...]:
    return tuple(_convert(model, item) for item in json.loads(payload))


def _decode_optional(model: type[T], payload: str) -> T | None:
    value = json.loads(payload)
    return None if value is None else _convert(model, value)


def _decode_uids(payload: str) -> tuple[int, ...]:
    return tuple(json.loads(payload))


def _ignore(payload: str) -> None:
    json.loads(payload)
    return None
