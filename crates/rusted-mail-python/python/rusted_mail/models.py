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
    limit: int = 100
    include_preview: bool = True

    def _as_native(self) -> Any:
        return _native_value(
            lambda: _native.FetchOptions(
                self.uid_set, self.mailbox, self.limit, self.include_preview
            )
        )


@dataclass(frozen=True, slots=True)
class BodyOptions:
    """Options for fetching a parsed IMAP message body."""

    mailbox: str = "INBOX"
    mark_seen: bool = False
    include_raw: bool = False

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
    has_attachment: bool | None = None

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
