"""Tests for the installed Python package's public facade."""

import asyncio
import dataclasses
import json
import unittest
from importlib.metadata import version

import rusted_mail
from rusted_mail import (
    Attachment,
    BodyOptions,
    CryptoDecryptionOptions,
    CryptoKeyFormat,
    CryptoKeyMaterial,
    CryptoProtocol,
    CryptoRecipient,
    CryptoSigner,
    CryptoVerificationOptions,
    ErrorCode,
    JmapEmailImport,
    JmapEmailQuery,
    JmapEmailSort,
    MailEngine,
    MailError,
    Message,
    OutboundCrypto,
    OutboundCryptoMode,
    PasswordCredentials,
    Pop3AccountConfig,
    Pop3MailboxStatus,
    Pop3MessageInfo,
    Pop3ServerConfig,
    Pop3TlsMode,
    ProviderDiscovery,
    SearchOptions,
    SortCriterion,
    SortOptions,
    TlsMode,
)
from rusted_mail._rusted_mail import NativeMailError
from rusted_mail.errors import _await_native
from rusted_mail.models import _decode, _request_json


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
        self.assertEqual(rusted_mail.__version__, version("rusted-mail"))
        self.assertIn("MailEngine", rusted_mail.__all__)
        self.assertIn("Pop3Session", rusted_mail.__all__)

    def test_pop3_configuration_and_results_are_typed(self) -> None:
        account = Pop3AccountConfig(
            email="alice@example.com",
            credentials=PasswordCredentials("pop3-secret"),
            server=Pop3ServerConfig("pop.example.com", tls_mode=Pop3TlsMode.START_TLS),
            username="alice",
        )
        self.assertNotIn("pop3-secret", repr(account))
        self.assertIsNotNone(account._as_native())

        status = _decode(
            Pop3MailboxStatus,
            '{"messageCount":2,"totalOctets":4096}',
        )
        self.assertEqual(status.message_count, 2)
        info = _decode(
            Pop3MessageInfo,
            '{"sequenceNumber":1,"octets":2048,"uniqueId":"uid-1"}',
        )
        self.assertEqual(info.unique_id, "uid-1")

    def test_rich_search_and_sort_use_core_wire_format(self) -> None:
        payload = json.loads(
            _request_json(
                SortOptions(
                    search=SearchOptions(body="needle", flagged=True),
                    criteria=(SortCriterion.SUBJECT, SortCriterion.DATE),
                    reverse=True,
                )
            )
        )
        self.assertEqual(payload["body"], "needle")
        self.assertTrue(payload["flagged"])
        self.assertEqual(payload["criteria"], ["SUBJECT", "DATE"])
        self.assertNotIn("search", payload)

    def test_crypto_material_is_redacted_and_serialized(self) -> None:
        key = CryptoKeyMaterial(CryptoKeyFormat.PEM, "private-key", "passphrase")
        self.assertNotIn("private-key", repr(key))
        self.assertNotIn("passphrase", repr(key))

        body = json.loads(
            _request_json(
                BodyOptions(
                    crypto_verification=CryptoVerificationOptions(
                        materials=(key,), require_valid_signature=True
                    ),
                    crypto_decryption=CryptoDecryptionOptions((key,)),
                )
            )
        )
        self.assertTrue(body["cryptoVerification"]["requireValidSignature"])
        self.assertEqual(body["cryptoDecryption"]["materials"][0]["format"], "PEM")

        message = Message(
            to=("bob@example.com",),
            subject="Encrypted",
            crypto=OutboundCrypto(
                CryptoProtocol.OPENPGP,
                OutboundCryptoMode.SIGN_AND_ENCRYPT,
                signer=CryptoSigner(key),
                recipients=(CryptoRecipient(key),),
            ),
        )
        outbound = json.loads(_request_json(message))
        self.assertEqual(outbound["crypto"]["protocol"], "OPENPGP")
        self.assertEqual(outbound["crypto"]["mode"], "SIGN_AND_ENCRYPT")

    def test_jmap_import_and_sort_wire_format(self) -> None:
        request = JmapEmailImport.from_bytes(
            b"Subject: hello\r\n\r\nBody", ("inbox",), keywords=("$seen",)
        )
        payload = json.loads(_request_json(request))
        self.assertNotIn("Subject", repr(request))
        self.assertEqual(payload["mailboxIds"], ["inbox"])

        query = json.loads(
            _request_json(JmapEmailQuery(sort=(JmapEmailSort.RECEIVED_AT,)))
        )
        self.assertEqual(query["sort"], ["RECEIVED_AT"])
        self.assertFalse(query["descending"])

        page = json.loads(
            _request_json(
                JmapEmailQuery(
                    descending=True, position=50, limit=25, calculate_total=True
                )
            )
        )
        self.assertTrue(page["descending"])
        self.assertEqual(page["position"], 50)
        self.assertEqual(page["limit"], 25)
        self.assertTrue(page["calculateTotal"])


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
