# Stalwart E2E coverage

This fixture uses one real mail server for every protocol implemented by
rusted-mail. It pins Stalwart `v0.16.16` and Stalwart CLI `1.0.12`, bootstraps
an ephemeral domain and user, runs the ignored Rust test, and deletes the
containers and volumes afterward.

Run it from the repository root (Docker, Docker Compose, curl, and OpenSSL are
required):

```bash
./scripts/test-stalwart-e2e.sh
```

Set `KEEP_STALWART=1` to retain the fixture after a run for debugging. Host
ports can be changed with `STALWART_SMTP_PORT`, `STALWART_IMAP_PORT`,
`STALWART_POP3_PORT`, `STALWART_HTTPS_PORT`, and `STALWART_ADMIN_PORT`.

## Coverage

| Protocol | Transport | Public rusted-mail operations exercised |
| --- | --- | --- |
| SMTP | Authenticated implicit TLS submission | Compose and send multipart text/HTML mail with an attachment |
| IMAP | Implicit TLS | Authenticate, capabilities, list/search/fetch, parse body, download attachment, flags, and mailbox create/rename/subscribe/delete |
| POP3 | Implicit TLS | Authenticate, capabilities, STAT, LIST/UIDL, parsed/raw RETR, NOOP, DELE/RSET, and QUIT |
| JMAP | HTTPS | Session discovery/authentication, session metadata, mailbox list/get/create/rename/delete, email query/get, and keyword mutation |

The script extracts Stalwart's ephemeral self-signed certificate and supplies
it through `MailEngineBuilder::add_trusted_root_certificate_der`. Certificate
and hostname verification therefore stay enabled for every protocol. Localhost
and each nonstandard host port are also explicitly allowlisted by the test.
