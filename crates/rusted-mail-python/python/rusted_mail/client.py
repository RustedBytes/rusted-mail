"""High-level asynchronous Rusted Mail clients."""

from __future__ import annotations

from types import TracebackType
from typing import Any, TypeVar

from . import _rusted_mail as _native
from .errors import _await_native, _json
from .models import (
    AccountConfig,
    AttachmentData,
    BodyOptions,
    CopyResult,
    FetchOptions,
    ImapCapabilities,
    JmapAccountConfig,
    JmapEmail,
    JmapEmailQuery,
    JmapMailbox,
    JmapQueryResult,
    JmapSessionInfo,
    MailboxInfo,
    MailboxStats,
    MailboxStatus,
    Message,
    MessageBody,
    MessageSet,
    MessageSummary,
    ProviderDiscovery,
    SearchOptions,
    SendAndSaveResult,
    SendResult,
    SpecialFolders,
    _decode,
    _decode_many,
    _decode_optional,
    _decode_uids,
    _ignore,
)

_EngineT = TypeVar("_EngineT", bound="MailEngine")
_SessionT = TypeVar("_SessionT", bound="_AsyncSession")


class MailEngine:
    """Entry point for provider discovery and authenticated mail sessions."""

    def __init__(self) -> None:
        self._native = _native.MailEngine()

    @classmethod
    async def create(
        cls: type[_EngineT],
        *,
        timeout_seconds: float | None = None,
        max_attachment_bytes: int | None = None,
        log_level: str | None = None,
    ) -> _EngineT:
        """Build an engine with optional runtime limits and tracing level."""
        instance = cls.__new__(cls)
        instance._native = await _await_native(
            _native.MailEngine.create(timeout_seconds, max_attachment_bytes, log_level)
        )
        return instance

    async def discover(self, email_or_domain: str) -> ProviderDiscovery:
        """Discover conventional IMAP and SMTP settings for an address or domain."""
        return _decode(
            ProviderDiscovery,
            await _json(self._native.discover(email_or_domain)),
        )

    async def connect_imap(self, account: AccountConfig) -> ImapSession:
        """Open an authenticated IMAP session, with SMTP when configured."""
        native = await _await_native(self._native.connect_imap(account._as_native()))
        return ImapSession(native)

    async def connect_jmap(self, account: JmapAccountConfig) -> JmapSession:
        """Open an authenticated JMAP session."""
        native = await _await_native(self._native.connect_jmap(account._as_native()))
        return JmapSession(native)


class _AsyncSession:
    _native: Any

    async def __aenter__(self: _SessionT) -> _SessionT:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()

    async def close(self) -> None:
        """Close the session. Calling this more than once is safe."""
        _ignore(await _json(self._native.close()))


class ImapSession(_AsyncSession):
    """An owned asynchronous IMAP session and optional SMTP transport."""

    def __init__(self, native: Any) -> None:
        self._native = native

    @property
    def id(self) -> int:
        """Return the process-local session identifier."""
        return self._native.id

    async def list_mailboxes(self) -> tuple[MailboxInfo, ...]:
        return _decode_many(MailboxInfo, await _json(self._native.list_mailboxes()))

    async def list_subscribed_mailboxes(self) -> tuple[MailboxInfo, ...]:
        return _decode_many(
            MailboxInfo, await _json(self._native.list_subscribed_mailboxes())
        )

    async def special_folders(self) -> SpecialFolders:
        return _decode(SpecialFolders, await _json(self._native.special_folders()))

    async def capabilities(self, *, refresh: bool = False) -> ImapCapabilities:
        return _decode(
            ImapCapabilities, await _json(self._native.capabilities(refresh))
        )

    async def mailbox_stats(self, mailbox: str) -> MailboxStats:
        return _decode(MailboxStats, await _json(self._native.mailbox_stats(mailbox)))

    async def select_mailbox(
        self, mailbox: str, *, read_only: bool = False
    ) -> MailboxStatus:
        return _decode(
            MailboxStatus,
            await _json(self._native.select_mailbox(mailbox, read_only)),
        )

    async def fetch(
        self, options: FetchOptions | None = None
    ) -> tuple[MessageSummary, ...]:
        """Fetch parsed message summaries using an IMAP UID-set."""
        options = options or FetchOptions()
        return _decode_many(
            MessageSummary, await _json(self._native.fetch(options._as_native()))
        )

    async def fetch_body(
        self, uid: int, options: BodyOptions | None = None
    ) -> MessageBody:
        options = options or BodyOptions()
        return _decode(
            MessageBody,
            await _json(self._native.fetch_body(uid, options._as_native())),
        )

    async def fetch_attachment(
        self, uid: int, index: int, options: BodyOptions | None = None
    ) -> AttachmentData:
        options = options or BodyOptions()
        return _decode(
            AttachmentData,
            await _json(
                self._native.fetch_attachment(uid, index, options._as_native())
            ),
        )

    async def search(self, options: SearchOptions | None = None) -> tuple[int, ...]:
        options = options or SearchOptions()
        return _decode_uids(await _json(self._native.search(options._as_native())))

    async def mark_read(self, messages: MessageSet, read: bool = True) -> None:
        _ignore(await _json(self._native.mark_read(messages._as_native(), read)))

    async def set_flag(self, messages: MessageSet, flag: str, enabled: bool) -> None:
        _ignore(
            await _json(self._native.set_flag(messages._as_native(), flag, enabled))
        )

    async def move_messages(self, messages: MessageSet, target_mailbox: str) -> None:
        _ignore(
            await _json(
                self._native.move_messages(messages._as_native(), target_mailbox)
            )
        )

    async def copy_messages(
        self, messages: MessageSet, target_mailbox: str
    ) -> CopyResult:
        return _decode(
            CopyResult,
            await _json(
                self._native.copy_messages(messages._as_native(), target_mailbox)
            ),
        )

    async def archive(self, messages: MessageSet) -> None:
        _ignore(await _json(self._native.archive(messages._as_native())))

    async def mark_spam(self, messages: MessageSet) -> None:
        _ignore(await _json(self._native.mark_spam(messages._as_native())))

    async def move_to_trash(self, messages: MessageSet) -> None:
        _ignore(await _json(self._native.move_to_trash(messages._as_native())))

    async def delete_messages(
        self, messages: MessageSet, *, expunge: bool = False
    ) -> None:
        _ignore(
            await _json(self._native.delete_messages(messages._as_native(), expunge))
        )

    async def send(self, message: Message) -> SendResult:
        return _decode(SendResult, await _json(self._native.send(message._as_native())))

    async def send_and_save(self, message: Message) -> SendAndSaveResult:
        return _decode(
            SendAndSaveResult,
            await _json(self._native.send_and_save(message._as_native())),
        )

    async def create_mailbox(self, mailbox: str) -> None:
        _ignore(await _json(self._native.create_mailbox(mailbox)))

    async def delete_mailbox(self, mailbox: str) -> None:
        _ignore(await _json(self._native.delete_mailbox(mailbox)))

    async def rename_mailbox(self, old_name: str, new_name: str) -> None:
        _ignore(await _json(self._native.rename_mailbox(old_name, new_name)))

    async def set_subscribed(self, mailbox: str, subscribed: bool) -> None:
        _ignore(await _json(self._native.set_subscribed(mailbox, subscribed)))


class JmapSession(_AsyncSession):
    """An owned asynchronous JMAP mail session."""

    def __init__(self, native: Any) -> None:
        self._native = native

    @property
    def id(self) -> int:
        return self._native.id

    @property
    def default_account_id(self) -> str:
        return self._native.default_account_id

    async def session_info(self) -> JmapSessionInfo:
        return _decode(JmapSessionInfo, await _json(self._native.session_info()))

    async def refresh(self) -> JmapSessionInfo:
        return _decode(JmapSessionInfo, await _json(self._native.refresh()))

    async def list_mailboxes(self) -> tuple[JmapMailbox, ...]:
        return _decode_many(JmapMailbox, await _json(self._native.list_mailboxes()))

    async def get_mailbox(self, mailbox_id: str) -> JmapMailbox | None:
        return _decode_optional(
            JmapMailbox, await _json(self._native.get_mailbox(mailbox_id))
        )

    async def create_mailbox(
        self, name: str, *, parent_id: str | None = None
    ) -> JmapMailbox:
        return _decode(
            JmapMailbox,
            await _json(self._native.create_mailbox(name, parent_id)),
        )

    async def rename_mailbox(self, mailbox_id: str, name: str) -> JmapMailbox:
        return _decode(
            JmapMailbox,
            await _json(self._native.rename_mailbox(mailbox_id, name)),
        )

    async def delete_mailbox(
        self, mailbox_id: str, *, delete_emails: bool = False
    ) -> None:
        _ignore(await _json(self._native.delete_mailbox(mailbox_id, delete_emails)))

    async def get_email(self, email_id: str) -> JmapEmail | None:
        return _decode_optional(
            JmapEmail, await _json(self._native.get_email(email_id))
        )

    async def query_emails(
        self, query: JmapEmailQuery | None = None
    ) -> JmapQueryResult:
        query = query or JmapEmailQuery()
        return _decode(
            JmapQueryResult,
            await _json(self._native.query_emails(query._as_native())),
        )

    async def set_email_keyword(
        self, email_id: str, keyword: str, enabled: bool
    ) -> None:
        _ignore(await _json(self._native.set_email_keyword(email_id, keyword, enabled)))

    async def set_email_mailboxes(
        self, email_id: str, mailbox_ids: tuple[str, ...]
    ) -> None:
        _ignore(
            await _json(self._native.set_email_mailboxes(email_id, list(mailbox_ids)))
        )

    async def destroy_email(self, email_id: str) -> None:
        _ignore(await _json(self._native.destroy_email(email_id)))
