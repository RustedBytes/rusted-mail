# Rusted Mail for Python

Typed, asynchronous Python bindings for the Rusted Mail protocol engine. The
package exposes provider discovery, IMAP/SMTP sessions, and JMAP through native
`asyncio` awaitables. It supports Python 3.10 and newer with a stable ABI wheel.

> **Status:** pre-1.0. The API is ready for evaluation, but may evolve before a
> stable release. Storage, offline queues, Turso, and callback-manager APIs are
> intentionally not part of this package yet.

## Install

Once released on PyPI:

```bash
python -m pip install rusted-mail
```

To build the current checkout, install Rust and
[`maturin`](https://www.maturin.rs), then run:

```bash
cd crates/rusted-mail-python
python -m venv .venv
. .venv/bin/activate
python -m pip install 'maturin>=1.9,<2'
maturin develop
```

## IMAP and SMTP

```python
import asyncio

from rusted_mail import (
    AccountConfig,
    FetchOptions,
    MailEngine,
    Message,
    PasswordCredentials,
    ServerConfig,
    TlsMode,
)


async def main() -> None:
    account = AccountConfig(
        email="alice@example.com",
        credentials=PasswordCredentials("application-password"),
        imap=ServerConfig("imap.example.com", 993),
        smtp=ServerConfig(
            "smtp.example.com", 587, tls_mode=TlsMode.START_TLS
        ),
    )

    engine = await MailEngine.create(timeout_seconds=20)
    async with await engine.connect_imap(account) as mail:
        messages = await mail.fetch(FetchOptions(limit=25))
        for message in messages:
            print(message.uid, message.subject)

        await mail.send(
            Message(
                to=("bob@example.com",),
                subject="Hello",
                text="Sent with Rusted Mail",
            )
        )


asyncio.run(main())
```

`PasswordCredentials` and `OAuthCredentials` hide secrets from their `repr`.
Sessions are asynchronous context managers, and `close()` is idempotent.
Cancelling a Python task cancels the Rust future as well.

## JMAP

```python
from rusted_mail import JmapAccountConfig, MailEngine, OAuthCredentials

account = JmapAccountConfig(
    url="https://api.example.com/.well-known/jmap",
    credentials=OAuthCredentials(access_token),
)

engine = MailEngine()
async with await engine.connect_jmap(account) as jmap:
    mailboxes = await jmap.list_mailboxes()
    result = await jmap.query_emails()
```

## Errors

All engine failures are raised as `MailError` with a stable `ErrorCode`:

```python
from rusted_mail import ErrorCode, MailError

try:
    session = await engine.connect_imap(account)
except MailError as error:
    if error.code is ErrorCode.AUTH:
        print("Credentials were rejected")
    else:
        raise
```

The Python facade has no required Python dependencies. Data crossing the native
boundary becomes frozen, slotted standard-library dataclasses and enums, and
the package includes a `py.typed` marker for type checkers.

## Develop and verify

```bash
cargo fmt --all -- --check
cargo clippy -p rusted-mail-python --all-targets -- -D warnings
cargo test -p rusted-mail-python

cd crates/rusted-mail-python
python -m pip install --group dev
maturin develop
ruff format --check python tests
ruff check python tests
pyright
python -m unittest discover -s tests
maturin build
```

The `crypto-openpgp` and `crypto-smime` Cargo features forward to the core
engine. License: MIT.
