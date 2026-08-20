"""High-level asynchronous Rusted Mail clients."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from types import TracebackType
from typing import Any, TypeVar

from . import _rusted_mail as _native
from .errors import _await_native, _json
from .models import (
    AccountConfig,
    AttachmentChunk,
    AttachmentChunkOptions,
    AttachmentData,
    BodyOptions,
    CopyResult,
    FetchOptions,
    ForwardMessage,
    IdleOptions,
    ImapCapabilities,
    ImapNamespace,
    JmapAccountConfig,
    JmapEmail,
    JmapEmailImport,
    JmapEmailQuery,
    JmapMailbox,
    JmapMailboxQuery,
    JmapQueryResult,
    JmapSessionInfo,
    MailboxChangeEvent,
    MailboxChanges,
    MailboxInfo,
    MailboxQuota,
    MailboxStats,
    MailboxStatus,
    Message,
    MessageBody,
    MessageSet,
    MessageSummary,
    MessageThread,
    Pop3AccountConfig,
    Pop3Capabilities,
    Pop3MailboxStatus,
    Pop3Message,
    Pop3MessageInfo,
    ProviderDiscovery,
    ReplyMessage,
    SaveDraftResult,
    SearchOptions,
    SendAndSaveResult,
    SendResult,
    SortOptions,
    SpecialFolders,
    SyncOptions,
    SyncResult,
    ThreadOptions,
    _decode,
    _decode_many,
    _decode_optional,
    _decode_uids,
    _ignore,
    _request_json,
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

    async def check_smtp_connection(self, account: AccountConfig) -> None:
        """Connect and authenticate to SMTP without sending a message."""
        _ignore(await _json(self._native.check_smtp_connection(account._as_native())))

    async def connect_jmap(self, account: JmapAccountConfig) -> JmapSession:
        """Open an authenticated JMAP session."""
        native = await _await_native(self._native.connect_jmap(account._as_native()))
        return JmapSession(native)

    async def connect_pop3(self, account: Pop3AccountConfig) -> Pop3Session:
        """Open an authenticated POP3 USER/PASS session."""
        native = await _await_native(self._native.connect_pop3(account._as_native()))
        return Pop3Session(native)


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
        self, mailbox: str, *, read_only: bool = True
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
            await _json(self._native.fetch_body_json(uid, _request_json(options))),
        )

    async def fetch_attachment(
        self, uid: int, index: int, options: BodyOptions | None = None
    ) -> AttachmentData:
        options = options or BodyOptions()
        return _decode(
            AttachmentData,
            await _json(
                self._native.fetch_attachment_json(uid, index, _request_json(options))
            ),
        )

    async def search(self, options: SearchOptions | None = None) -> tuple[int, ...]:
        options = options or SearchOptions()
        return _decode_uids(
            await _json(self._native.search_json(_request_json(options)))
        )

    async def namespace(self) -> ImapNamespace:
        """Return personal, other-user, and shared IMAP namespaces."""
        return _decode(ImapNamespace, await _json(self._native.namespace()))

    async def mailbox_quota(self, mailbox: str = "INBOX") -> MailboxQuota:
        """Return quota roots and resources for a mailbox."""
        return _decode(MailboxQuota, await _json(self._native.mailbox_quota(mailbox)))

    async def sync_mailbox(self, options: SyncOptions | None = None) -> SyncResult:
        """Synchronize a mailbox from known UID and modification state."""
        options = options or SyncOptions()
        return _decode(
            SyncResult,
            await _json(self._native.sync_mailbox(_request_json(options))),
        )

    async def fetch_attachment_chunk(
        self,
        uid: int,
        index: int,
        options: AttachmentChunkOptions | None = None,
    ) -> AttachmentChunk:
        """Fetch one independently decodable attachment byte range."""
        options = options or AttachmentChunkOptions()
        return _decode(
            AttachmentChunk,
            await _json(
                self._native.fetch_attachment_chunk(uid, index, _request_json(options))
            ),
        )

    async def stream_attachment_chunks(
        self,
        uid: int,
        index: int,
        options: AttachmentChunkOptions | None = None,
    ) -> AsyncIterator[AttachmentChunk]:
        """Yield attachment chunks until the native response reports EOF."""
        options = options or AttachmentChunkOptions()
        if options.length <= 0 or options.offset < 0:
            raise ValueError("length must be positive and offset must be non-negative")
        offset = options.offset
        while True:
            chunk = await self.fetch_attachment_chunk(
                uid,
                index,
                AttachmentChunkOptions(
                    mailbox=options.mailbox,
                    mark_seen=options.mark_seen,
                    offset=offset,
                    length=options.length,
                ),
            )
            yield chunk
            if chunk.eof:
                break
            next_offset = chunk.offset + chunk.length
            if next_offset <= offset:
                raise RuntimeError("attachment chunk did not advance")
            offset = next_offset

    async def sorted_search(
        self, options: SortOptions | None = None
    ) -> tuple[int, ...]:
        """Run server-side IMAP SORT."""
        options = options or SortOptions()
        return _decode_uids(
            await _json(self._native.sorted_search(_request_json(options)))
        )

    async def thread(
        self, options: ThreadOptions | None = None
    ) -> tuple[MessageThread, ...]:
        """Run server-side IMAP THREAD."""
        options = options or ThreadOptions()
        return _decode_many(
            MessageThread,
            await _json(self._native.thread(_request_json(options))),
        )

    async def wait_for_mailbox_changes(
        self, options: IdleOptions | None = None
    ) -> MailboxChanges:
        """Collect one bounded batch of IMAP IDLE events."""
        options = options or IdleOptions()
        return _decode(
            MailboxChanges,
            await _json(self._native.wait_for_mailbox_changes(_request_json(options))),
        )

    async def watch_mailbox_changes(
        self, options: IdleOptions | None = None
    ) -> AsyncIterator[MailboxChanges]:
        """Yield consecutive bounded IMAP IDLE batches until cancelled."""
        options = options or IdleOptions()
        while True:
            yield await self.wait_for_mailbox_changes(options)

    async def watch_mailbox_events(
        self, options: IdleOptions | None = None
    ) -> AsyncIterator[MailboxChangeEvent]:
        """Yield individual IMAP IDLE events until cancelled."""
        async for changes in self.watch_mailbox_changes(options):
            for event in changes.events:
                yield event

    async def mark_read(self, messages: MessageSet, read: bool = True) -> None:
        _ignore(await _json(self._native.mark_read(messages._as_native(), read)))

    async def mark_starred(self, messages: MessageSet, starred: bool = True) -> None:
        await self.set_flag(messages, "\\Flagged", starred)

    async def mark_answered(self, messages: MessageSet, answered: bool = True) -> None:
        await self.set_flag(messages, "\\Answered", answered)

    async def mark_deleted(self, messages: MessageSet, deleted: bool = True) -> None:
        await self.set_flag(messages, "\\Deleted", deleted)

    async def mark_draft(self, messages: MessageSet, draft: bool = True) -> None:
        await self.set_flag(messages, "\\Draft", draft)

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

    async def expunge(self) -> None:
        """Permanently remove messages marked deleted in the selected mailbox."""
        _ignore(await _json(self._native.expunge()))

    async def send(self, message: Message) -> SendResult:
        return _decode(
            SendResult, await _json(self._native.send_json(_request_json(message)))
        )

    async def send_and_save(self, message: Message) -> SendAndSaveResult:
        return _decode(
            SendAndSaveResult,
            await _json(self._native.send_and_save_json(_request_json(message))),
        )

    async def send_reply(self, reply: ReplyMessage) -> SendResult:
        return _decode(
            SendResult,
            await _json(self._native.send_variant("reply", _request_json(reply))),
        )

    async def send_forward(self, forward: ForwardMessage) -> SendResult:
        return _decode(
            SendResult,
            await _json(self._native.send_variant("forward", _request_json(forward))),
        )

    async def send_reply_and_save(self, reply: ReplyMessage) -> SendAndSaveResult:
        return _decode(
            SendAndSaveResult,
            await _json(
                self._native.send_variant("reply_and_save", _request_json(reply))
            ),
        )

    async def send_forward_and_save(self, forward: ForwardMessage) -> SendAndSaveResult:
        return _decode(
            SendAndSaveResult,
            await _json(
                self._native.send_variant("forward_and_save", _request_json(forward))
            ),
        )

    async def save_draft(self, message: Message) -> SaveDraftResult:
        return _decode(
            SaveDraftResult,
            await _json(self._native.send_variant("draft", _request_json(message))),
        )

    async def save_reply_draft(self, reply: ReplyMessage) -> SaveDraftResult:
        return _decode(
            SaveDraftResult,
            await _json(self._native.send_variant("reply_draft", _request_json(reply))),
        )

    async def save_forward_draft(self, forward: ForwardMessage) -> SaveDraftResult:
        return _decode(
            SaveDraftResult,
            await _json(
                self._native.send_variant("forward_draft", _request_json(forward))
            ),
        )

    async def create_mailbox(self, mailbox: str) -> None:
        _ignore(await _json(self._native.create_mailbox(mailbox)))

    async def delete_mailbox(self, mailbox: str) -> None:
        _ignore(await _json(self._native.delete_mailbox(mailbox)))

    async def rename_mailbox(self, old_name: str, new_name: str) -> None:
        _ignore(await _json(self._native.rename_mailbox(old_name, new_name)))

    async def set_subscribed(self, mailbox: str, subscribed: bool) -> None:
        _ignore(await _json(self._native.set_subscribed(mailbox, subscribed)))


class Pop3Session(_AsyncSession):
    """An owned asynchronous POP3 mailbox session."""

    def __init__(self, native: Any) -> None:
        self._native = native

    async def capabilities(self) -> Pop3Capabilities:
        return _decode(Pop3Capabilities, await _json(self._native.capabilities()))

    async def status(self) -> Pop3MailboxStatus:
        return _decode(Pop3MailboxStatus, await _json(self._native.status()))

    async def list(self) -> tuple[Pop3MessageInfo, ...]:
        return _decode_many(Pop3MessageInfo, await _json(self._native.list()))

    async def retrieve(
        self, sequence_number: int, options: BodyOptions | None = None
    ) -> Pop3Message:
        options = options or BodyOptions()
        return _decode(
            Pop3Message,
            await _json(
                self._native.retrieve(sequence_number, options._as_native())
            ),
        )

    async def retrieve_raw(self, sequence_number: int) -> bytes:
        raw = await _json(self._native.retrieve_raw(sequence_number))
        return bytes(json.loads(raw))

    async def delete(self, sequence_number: int) -> None:
        _ignore(await _json(self._native.delete(sequence_number)))

    async def reset(self) -> None:
        _ignore(await _json(self._native.reset()))

    async def noop(self) -> None:
        _ignore(await _json(self._native.noop()))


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

    async def list_mailboxes(
        self, query: JmapMailboxQuery | None = None
    ) -> tuple[JmapMailbox, ...]:
        payload = (
            await _json(self._native.list_mailboxes())
            if query is None
            else await _json(self._native.list_mailboxes_query(_request_json(query)))
        )
        return _decode_many(JmapMailbox, payload)

    async def get_mailbox(self, mailbox_id: str) -> JmapMailbox:
        return _decode(JmapMailbox, await _json(self._native.get_mailbox(mailbox_id)))

    async def create_mailbox(
        self, name: str, *, parent_id: str | None = None
    ) -> JmapMailbox:
        return _decode(
            JmapMailbox,
            await _json(self._native.create_mailbox(name, parent_id)),
        )

    async def rename_mailbox(self, mailbox_id: str, name: str) -> JmapMailbox | None:
        return _decode_optional(
            JmapMailbox,
            await _json(self._native.rename_mailbox(mailbox_id, name)),
        )

    async def delete_mailbox(
        self, mailbox_id: str, *, delete_emails: bool = False
    ) -> None:
        _ignore(await _json(self._native.delete_mailbox(mailbox_id, delete_emails)))

    async def get_email(self, email_id: str) -> JmapEmail:
        return _decode(JmapEmail, await _json(self._native.get_email(email_id)))

    async def query_emails(
        self, query: JmapEmailQuery | None = None
    ) -> JmapQueryResult:
        query = query or JmapEmailQuery()
        return _decode(
            JmapQueryResult,
            await _json(self._native.query_emails_json(_request_json(query))),
        )

    async def import_email(self, request: JmapEmailImport) -> JmapEmail:
        """Import a complete RFC 5322 message into JMAP."""
        return _decode(
            JmapEmail,
            await _json(self._native.import_email(_request_json(request))),
        )

    async def set_email_keyword(
        self, email_id: str, keyword: str, enabled: bool
    ) -> JmapEmail | None:
        return _decode_optional(
            JmapEmail,
            await _json(self._native.set_email_keyword(email_id, keyword, enabled)),
        )

    async def set_email_keywords(
        self, email_id: str, keywords: tuple[str, ...]
    ) -> JmapEmail | None:
        return _decode_optional(
            JmapEmail,
            await _json(
                self._native.set_email_keywords(
                    email_id, _request_json({"keywords": keywords})
                )
            ),
        )

    async def set_email_mailboxes(
        self, email_id: str, mailbox_ids: tuple[str, ...]
    ) -> JmapEmail | None:
        return _decode_optional(
            JmapEmail,
            await _json(self._native.set_email_mailboxes(email_id, list(mailbox_ids))),
        )

    async def destroy_email(self, email_id: str) -> None:
        _ignore(await _json(self._native.destroy_email(email_id)))
