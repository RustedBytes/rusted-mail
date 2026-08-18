"""Structured exceptions exposed by Rusted Mail."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from enum import Enum
from typing import TypeVar

from . import _rusted_mail as _native


class ErrorCode(str, Enum):
    """Stable, machine-readable mail error categories."""

    NETWORK = "NETWORK"
    TLS = "TLS"
    AUTH = "AUTH"
    UNSUPPORTED_AUTH = "UNSUPPORTED_AUTH"
    CRYPTO = "CRYPTO"
    INVALID_REQUEST = "INVALID_REQUEST"
    NOT_FOUND = "NOT_FOUND"
    CANCELLED = "CANCELLED"
    SERVER = "SERVER"
    INTERNAL = "INTERNAL"


class MailError(RuntimeError):
    """A mail operation failure with a stable :attr:`code`."""

    def __init__(self, code: ErrorCode, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)

    def __str__(self) -> str:
        return f"{self.code.value}: {self.message}"


T = TypeVar("T")


def _public_error(error: BaseException) -> MailError:
    code, message = error.args
    try:
        public_code = ErrorCode(code)
    except ValueError:
        public_code = ErrorCode.INTERNAL
    return MailError(public_code, str(message))


def _native_value(factory: Callable[[], T]) -> T:
    try:
        return factory()
    except _native.NativeMailError as error:
        raise _public_error(error) from error


async def _await_native(awaitable: Awaitable[T]) -> T:
    try:
        return await awaitable
    except _native.NativeMailError as error:
        raise _public_error(error) from error


async def _json(awaitable: Awaitable[str]) -> str:
    return await _await_native(awaitable)
