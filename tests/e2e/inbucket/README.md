# Inbucket E2E coverage

The suite runs rusted-mail's public typed message builders and production MIME
composer against a real [Inbucket](https://github.com/inbucket/inbucket)
container. It submits the resulting envelope and message bytes through
Inbucket SMTP, retrieves and deletes the delivery through rusted-mail's public
POP3 API, and verifies both sides through Inbucket's REST API.

Run it from the repository root:

```bash
./scripts/test-inbucket-e2e.sh
```

The default host ports are SMTP `12500`, HTTP `19000`, and POP3 `11100`. Set
`INBUCKET_SMTP_PORT`, `INBUCKET_HTTP_PORT`, or `INBUCKET_POP3_PORT` before
running the script to override them.

## Protocol compatibility

| Protocol | rusted-mail | Inbucket | E2E status |
| --- | --- | --- | --- |
| SMTP | Yes | Yes | Covered: multipart text/HTML, attachment, To/Cc/Bcc delivery, and rejection |
| IMAP | Yes | No | Cannot be tested with Inbucket |
| JMAP | Yes | No | Cannot be tested with Inbucket |
| POP3 | Yes | Yes | Covered: capabilities, authentication, status, LIST/UIDL, MIME retrieval, NOOP, DELE/RSET, and QUIT commit |
| HTTP REST | No mail-client API | Yes | Used only as the independent delivery oracle |

Inbucket SMTP is intentionally plaintext and unauthenticated. Rusted-mail's
public account transport requires TLS or STARTTLS and SMTP authentication, so
this test uses a narrowly scoped test-only plaintext transport after exercising
the public message-model serialization and production composition code. It does
not weaken rusted-mail's production SMTP transport defaults. POP3 plaintext is
an explicit API choice intended for trusted local test services; TLS and STLS
are also available for production POP3 servers.
