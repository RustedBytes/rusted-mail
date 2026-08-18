"""Tests for the installed Python package's public facade."""

import asyncio
import dataclasses
import unittest

import rusted_mail
from rusted_mail import (
    Attachment,
    ErrorCode,
    MailEngine,
    MailError,
    PasswordCredentials,
    ProviderDiscovery,
    TlsMode,
)
from rusted_mail._rusted_mail import NativeMailError
from rusted_mail.errors import _await_native
from rusted_mail.models import _decode


class ModelTests(unittest.TestCase):
    def test_credentials_do_not_reveal_secret(self) -> None:
        credentials = PasswordCredentials("top-secret")
        self.assertNotIn("top-secret", repr(credentials))

    def test_discovery_wire_format_becomes_typed_models(self) -> None:
        discovery = _decode(
            ProviderDiscovery,
            '{"provider":"Example","domains":["example.com"],'
            '"imap":{"host":"imap.example.com","port":993,"tls":"tls",'
            '"timeoutMs":30000},"smtp":{"host":"smtp.example.com","port":587,'
            '"tls":"startTls","timeoutMs":10000},"authNotes":"Use OAuth",'
            '"source":"BUILT_IN_PRESET"}',
        )
        self.assertEqual(discovery.imap.tls_mode, TlsMode.TLS)
        self.assertEqual(discovery.smtp.timeout_seconds, 10)
        self.assertTrue(dataclasses.is_dataclass(discovery))

    def test_attachment_requires_exactly_one_source(self) -> None:
        with self.assertRaises(ValueError):
            Attachment("message.txt", "text/plain")
        attachment = Attachment.from_bytes("message.txt", "text/plain", b"hello")
        self.assertNotIn("hello", repr(attachment))

    def test_public_exports_are_declared(self) -> None:
        self.assertEqual(rusted_mail.__version__, "0.1.0")
        self.assertIn("MailEngine", rusted_mail.__all__)


class AsyncBridgeTests(unittest.IsolatedAsyncioTestCase):
    async def test_native_errors_become_structured_public_errors(self) -> None:
        async def fail() -> None:
            raise NativeMailError("AUTH", "rejected")

        with self.assertRaises(MailError) as caught:
            await _await_native(fail())
        self.assertIs(caught.exception.code, ErrorCode.AUTH)
        self.assertEqual(caught.exception.message, "rejected")

    async def test_cancellation_is_not_wrapped(self) -> None:
        async def wait_forever() -> None:
            await asyncio.Event().wait()

        task = asyncio.create_task(_await_native(wait_forever()))
        await asyncio.sleep(0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

    async def test_engine_builder_validates_timeout(self) -> None:
        with self.assertRaises(MailError) as caught:
            await MailEngine.create(timeout_seconds=0)
        self.assertIs(caught.exception.code, ErrorCode.INVALID_REQUEST)


if __name__ == "__main__":
    unittest.main()
