//! Async POP3 transport and RFC 1939 response parsing.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use rustls_pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::api::{
    Pop3AccountConfig, Pop3Capabilities, Pop3MailboxStatus, Pop3MessageInfo, Pop3TlsMode,
};
use crate::error::Error;
use crate::internal_imap::tls::tls_connector_with_additional_roots;
use crate::network_security::resolve_runtime_host_socket_addrs;

const MAX_STATUS_LINE_BYTES: usize = 64 * 1024;

trait Pop3Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> Pop3Io for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

type Pop3Stream = Box<dyn Pop3Io>;

pub(crate) struct Pop3Connection {
    reader: BufReader<Pop3Stream>,
    timeout: Duration,
    max_response_bytes: usize,
    capabilities: Pop3Capabilities,
    /// `None` until a successful `CAPA` or a `UIDL` probe settles it.
    uidl_supported: Option<bool>,
    /// Set while a reply is outstanding. It stays set when a command fails or
    /// is cancelled midway, because POP3 replies carry no tags and the next
    /// command would otherwise consume the leftovers.
    out_of_sync: bool,
}

impl Pop3Connection {
    fn new(stream: Pop3Stream, timeout: Duration, max_response_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(stream),
            timeout,
            max_response_bytes,
            capabilities: Pop3Capabilities::default(),
            uidl_supported: None,
            out_of_sync: false,
        }
    }

    pub(crate) async fn connect(account: &Pop3AccountConfig) -> Result<Self, Error> {
        validate_clean_atom("POP3 username", account.username())?;
        validate_clean_atom("POP3 password", account.password()?)?;

        let runtime = crate::session::runtime_config().lock().await.clone();
        if !runtime.password_auth_allowed() {
            return Err(Error::InvalidRequest(
                "password authentication is disabled by runtime config".to_string(),
            ));
        }
        let port = account.server().port();
        let allowed_ports = runtime.effective_allowed_ports();
        if !allowed_ports.is_empty() && !allowed_ports.contains(&port) {
            return Err(Error::InvalidRequest(format!(
                "POP3 port {port} is not present in the runtime allowed-port list"
            )));
        }
        let addrs =
            resolve_runtime_host_socket_addrs(account.server().host(), "pop3.host", port, &runtime)
                .await?;
        let timeout = account.server().connection_timeout();
        let max_response_bytes = runtime.effective_max_response_bytes();
        let trust_anchors = crate::session::decode_custom_trust_anchors(&runtime)
            .map_err(|error| Error::Crypto(error.to_string()))?;
        let connector = tls_connector_with_additional_roots(&trust_anchors)
            .map_err(|error| Error::Crypto(error.to_string()))?;
        Self::connect_addrs(account, addrs, timeout, max_response_bytes, &connector).await
    }

    async fn connect_addrs(
        account: &Pop3AccountConfig,
        addrs: Vec<SocketAddr>,
        timeout: Duration,
        max_response_bytes: usize,
        connector: &tokio_rustls::TlsConnector,
    ) -> Result<Self, Error> {
        let mut last_error = None;
        for addr in addrs {
            match Self::connect_addr(account, addr, timeout, max_response_bytes, connector).await {
                // Credentials go to one address only: a rejected login must
                // not be repeated against every address of the host.
                Ok(mut connection) => {
                    connection.authenticate(account).await?;
                    return Ok(connection);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Error::Network("pop3.host did not resolve to any usable address".to_string())
        }))
    }

    async fn connect_addr(
        account: &Pop3AccountConfig,
        addr: SocketAddr,
        timeout: Duration,
        max_response_bytes: usize,
        connector: &tokio_rustls::TlsConnector,
    ) -> Result<Self, Error> {
        let tcp = with_timeout(timeout, "POP3 TCP connection", TcpStream::connect(addr))
            .await?
            .map_err(|error| Error::Network(error.to_string()))?;
        let host = account.server().host();
        let mode = account.server().tls_mode();
        let stream: Pop3Stream = match mode {
            Pop3TlsMode::Tls => Box::new(connect_tls(connector, host, tcp, timeout).await?),
            Pop3TlsMode::StartTls | Pop3TlsMode::PlainText => Box::new(tcp),
        };
        let mut connection = Self::new(stream, timeout, max_response_bytes);
        connection.read_greeting().await?;

        if mode == Pop3TlsMode::StartTls {
            connection.command_ok("STLS").await?;
            let plain = connection.reader.into_inner();
            let tls = connect_tls(connector, host, plain, timeout).await?;
            connection = Self::new(Box::new(tls), timeout, max_response_bytes);
        }

        connection.refresh_capabilities().await?;
        Ok(connection)
    }

    async fn authenticate(&mut self, account: &Pop3AccountConfig) -> Result<(), Error> {
        self.command_auth(&format!("USER {}", account.username()))
            .await?;
        self.command_auth(&format!("PASS {}", account.password()?))
            .await?;
        self.refresh_capabilities().await
    }

    /// Re-reads `CAPA`, keeping the previous state when the server rejects it.
    async fn refresh_capabilities(&mut self) -> Result<(), Error> {
        match self.fetch_capabilities().await {
            Ok(capabilities) => {
                self.uidl_supported = Some(capabilities.uidl);
                self.capabilities = capabilities;
                Ok(())
            }
            Err(Error::Server(_)) if !self.out_of_sync => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn capabilities(&self) -> &Pop3Capabilities {
        &self.capabilities
    }

    pub(crate) async fn status(&mut self) -> Result<Pop3MailboxStatus, Error> {
        let response = self.command_ok("STAT").await?;
        let mut fields = response.split_whitespace();
        let message_count = parse_u32(fields.next(), "STAT message count")?;
        let total_octets = parse_u64(fields.next(), "STAT total octets")?;
        Ok(Pop3MailboxStatus {
            message_count,
            total_octets,
        })
    }

    pub(crate) async fn list(&mut self) -> Result<Vec<Pop3MessageInfo>, Error> {
        let lines = self.command_multiline("LIST").await?;
        let mut messages = Vec::with_capacity(lines.len());
        for line in lines {
            let text = String::from_utf8(line)
                .map_err(|_| Error::Server("LIST contained non-UTF-8 data".to_string()))?;
            let mut fields = text.split_whitespace();
            messages.push(Pop3MessageInfo {
                sequence_number: parse_u32(fields.next(), "LIST sequence number")?,
                octets: parse_u64(fields.next(), "LIST octet count")?,
                unique_id: None,
            });
        }

        if self.uidl_supported != Some(false) {
            let result = self.uidl_map().await;
            let unique_ids = self.settle_uidl(result)?.unwrap_or_default();
            for message in &mut messages {
                message.unique_id = unique_ids.get(&message.sequence_number).cloned();
            }
        }
        Ok(messages)
    }

    pub(crate) async fn message_info(
        &mut self,
        sequence_number: u32,
    ) -> Result<Pop3MessageInfo, Error> {
        let response = self.command_ok(&format!("LIST {sequence_number}")).await?;
        let mut fields = response.split_whitespace();
        let returned_sequence = parse_u32(fields.next(), "LIST sequence number")?;
        let octets = parse_u64(fields.next(), "LIST octet count")?;
        let uidl_response = if self.uidl_supported == Some(false) {
            None
        } else {
            let result = self.command_ok(&format!("UIDL {sequence_number}")).await;
            self.settle_uidl(result)?
        };
        let unique_id = if let Some(response) = uidl_response {
            let mut fields = response.split_whitespace();
            let uidl_sequence = parse_u32(fields.next(), "UIDL sequence number")?;
            if uidl_sequence != returned_sequence {
                return Err(Error::Server(
                    "POP3 LIST and UIDL sequence numbers disagreed".to_string(),
                ));
            }
            Some(
                fields
                    .next()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| Error::Server("UIDL response omitted unique ID".to_string()))?
                    .to_string(),
            )
        } else {
            None
        };
        Ok(Pop3MessageInfo {
            sequence_number: returned_sequence,
            octets,
            unique_id,
        })
    }

    pub(crate) async fn retrieve(&mut self, sequence_number: u32) -> Result<Vec<u8>, Error> {
        let lines = self
            .command_multiline(&format!("RETR {sequence_number}"))
            .await?;
        let estimated = lines.iter().map(|line| line.len().saturating_add(2)).sum();
        let mut raw = Vec::with_capacity(estimated);
        for line in lines {
            raw.extend_from_slice(&line);
            raw.extend_from_slice(b"\r\n");
        }
        Ok(raw)
    }

    pub(crate) async fn delete(&mut self, sequence_number: u32) -> Result<(), Error> {
        self.command_ok(&format!("DELE {sequence_number}")).await?;
        Ok(())
    }

    pub(crate) async fn reset(&mut self) -> Result<(), Error> {
        self.command_ok("RSET").await?;
        Ok(())
    }

    pub(crate) async fn noop(&mut self) -> Result<(), Error> {
        self.command_ok("NOOP").await?;
        Ok(())
    }

    pub(crate) async fn quit(&mut self) -> Result<(), Error> {
        self.command_ok("QUIT").await?;
        Ok(())
    }

    async fn read_greeting(&mut self) -> Result<(), Error> {
        let greeting = self.read_status_line().await?;
        parse_ok(&greeting).map(|_| ())
    }

    async fn fetch_capabilities(&mut self) -> Result<Pop3Capabilities, Error> {
        let lines = self.command_multiline("CAPA").await?;
        let entries = lines
            .into_iter()
            .map(|line| {
                String::from_utf8(line)
                    .map_err(|_| Error::Server("CAPA contained non-UTF-8 data".to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let has = |name: &str| {
            entries.iter().any(|entry| {
                entry
                    .split_whitespace()
                    .next()
                    .is_some_and(|value| value.eq_ignore_ascii_case(name))
            })
        };
        Ok(Pop3Capabilities {
            uidl: has("UIDL"),
            top: has("TOP"),
            user: has("USER"),
            starttls: has("STLS"),
            entries,
        })
    }

    /// Records whether `UIDL` works. RFC 2449 section 5 requires probing when
    /// `CAPA` is not implemented, so a rejection then means "unsupported".
    fn settle_uidl<T>(&mut self, result: Result<T, Error>) -> Result<Option<T>, Error> {
        match result {
            Ok(value) => {
                self.uidl_supported = Some(true);
                Ok(Some(value))
            }
            Err(Error::Server(_)) if self.uidl_supported.is_none() && !self.out_of_sync => {
                self.uidl_supported = Some(false);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    async fn uidl_map(&mut self) -> Result<HashMap<u32, String>, Error> {
        let mut result = HashMap::new();
        for line in self.command_multiline("UIDL").await? {
            let text = String::from_utf8(line)
                .map_err(|_| Error::Server("UIDL contained non-UTF-8 data".to_string()))?;
            let mut fields = text.split_whitespace();
            let sequence = parse_u32(fields.next(), "UIDL sequence number")?;
            let unique_id = fields
                .next()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| Error::Server("UIDL response omitted unique ID".to_string()))?;
            result.insert(sequence, unique_id.to_string());
        }
        Ok(result)
    }

    async fn command_auth(&mut self, command: &str) -> Result<String, Error> {
        match self.command_ok(command).await {
            Err(Error::Server(message)) => Err(Error::Auth(message)),
            result => result,
        }
    }

    async fn command_ok(&mut self, command: &str) -> Result<String, Error> {
        let response = self.command_status(command).await?;
        self.out_of_sync = false;
        Ok(response)
    }

    /// Sends a command and reads its status line. On `+OK` the reply is still
    /// marked outstanding, since a multi-line body may follow.
    async fn command_status(&mut self, command: &str) -> Result<String, Error> {
        self.write_command(command).await?;
        let response = self.read_status_line().await?;
        if response.starts_with("-ERR") {
            self.out_of_sync = false;
        }
        parse_ok(&response)
    }

    async fn command_multiline(&mut self, command: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.command_status(command).await?;
        let mut lines = Vec::new();
        let mut total = 0usize;
        loop {
            // Leave room for a stuffed dot or the terminating ".CRLF".
            let limit = self
                .max_response_bytes
                .saturating_sub(total)
                .saturating_add(3);
            let mut line = self.read_line(limit, true).await?;
            if line == b"." {
                self.out_of_sync = false;
                return Ok(lines);
            }
            if line.starts_with(b".") {
                line.remove(0);
            }
            total = total.saturating_add(line.len()).saturating_add(2);
            if total > self.max_response_bytes {
                return Err(Error::Network(format!(
                    "POP3 response exceeded {} bytes",
                    self.max_response_bytes
                )));
            }
            lines.push(line);
        }
    }

    async fn write_command(&mut self, command: &str) -> Result<(), Error> {
        if self.out_of_sync {
            return Err(Error::Network(
                "POP3 session is unusable after an incomplete reply; reconnect".to_string(),
            ));
        }
        self.out_of_sync = true;
        let timeout = self.timeout;
        with_timeout(timeout, "POP3 command write", async {
            self.reader.get_mut().write_all(command.as_bytes()).await?;
            self.reader.get_mut().write_all(b"\r\n").await?;
            self.reader.get_mut().flush().await
        })
        .await?
        .map_err(|error| Error::Network(error.to_string()))
    }

    async fn read_status_line(&mut self) -> Result<String, Error> {
        let line = with_timeout(
            self.timeout,
            "POP3 response read",
            self.read_line(MAX_STATUS_LINE_BYTES, false),
        )
        .await??;
        String::from_utf8(line)
            .map_err(|_| Error::Server("POP3 status line was not UTF-8".to_string()))
    }

    /// Reads one line of at most `limit` bytes including its terminator, which
    /// is stripped. With `require_crlf`, a bare LF is message data: treating it
    /// as a line end would let content forge the `CRLF.CRLF` terminator.
    async fn read_line(&mut self, limit: usize, require_crlf: bool) -> Result<Vec<u8>, Error> {
        let mut line = Vec::new();
        loop {
            let chunk = with_timeout(self.timeout, "POP3 response read", self.reader.fill_buf())
                .await?
                .map_err(|error| Error::Network(error.to_string()))?;
            if chunk.is_empty() {
                return Err(Error::Network("POP3 connection closed".to_string()));
            }
            let newline = chunk.iter().position(|byte| *byte == b'\n');
            let taken = newline.map_or(chunk.len(), |index| index + 1);
            if line.len().saturating_add(taken) > limit {
                return Err(Error::Network(format!(
                    "POP3 response exceeded its size limit ({limit} bytes left)"
                )));
            }
            line.extend_from_slice(&chunk[..taken]);
            self.reader.consume(taken);
            if newline.is_some() && (!require_crlf || line.ends_with(b"\r\n")) {
                break;
            }
        }
        line.pop();
        if line.ends_with(b"\r") {
            line.pop();
        }
        Ok(line)
    }
}

fn validate_clean_atom(name: &str, value: &str) -> Result<(), Error> {
    if value.trim().is_empty() {
        return Err(Error::InvalidRequest(format!("{name} must not be empty")));
    }
    if value.contains(['\r', '\n', '\0']) {
        return Err(Error::InvalidRequest(format!(
            "{name} must not contain CR, LF, or NUL"
        )));
    }
    Ok(())
}

fn parse_ok(line: &str) -> Result<String, Error> {
    if let Some(rest) = line.strip_prefix("+OK") {
        return Ok(rest.trim_start().to_string());
    }
    if let Some(rest) = line.strip_prefix("-ERR") {
        return Err(Error::Server(rest.trim_start().to_string()));
    }
    Err(Error::Server(format!("unexpected POP3 response: {line}")))
}

fn parse_u32(value: Option<&str>, name: &str) -> Result<u32, Error> {
    value
        .ok_or_else(|| Error::Server(format!("{name} was missing")))?
        .parse()
        .map_err(|_| Error::Server(format!("{name} was not an integer")))
}

fn parse_u64(value: Option<&str>, name: &str) -> Result<u64, Error> {
    value
        .ok_or_else(|| Error::Server(format!("{name} was missing")))?
        .parse()
        .map_err(|_| Error::Server(format!("{name} was not an integer")))
}

async fn connect_tls<S>(
    connector: &tokio_rustls::TlsConnector,
    host: &str,
    stream: S,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| Error::InvalidRequest("invalid POP3 TLS server name".to_string()))?;
    with_timeout(
        timeout,
        "POP3 TLS handshake",
        connector.connect(server_name, stream),
    )
    .await?
    .map_err(|error| Error::Network(format!("POP3 TLS handshake failed: {error}")))
}

async fn with_timeout<T>(
    timeout: Duration,
    operation: &str,
    future: impl Future<Output = T>,
) -> Result<T, Error> {
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| Error::Network(format!("{operation} timed out")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    async fn read_command(reader: &mut BufReader<tokio::io::DuplexStream>) -> String {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        line.trim_end().to_string()
    }

    #[tokio::test]
    async fn scripted_pop3_session_parses_lists_uidl_and_dot_stuffed_messages() {
        let (client, server) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            let mut server = BufReader::new(server);
            server
                .get_mut()
                .write_all(b"+OK test server ready\r\n")
                .await
                .unwrap();
            assert_eq!(read_command(&mut server).await, "CAPA");
            server
                .get_mut()
                .write_all(b"+OK capabilities\r\nUIDL\r\nTOP\r\nUSER\r\n.\r\n")
                .await
                .unwrap();
            assert_eq!(read_command(&mut server).await, "USER alice");
            server.get_mut().write_all(b"+OK user\r\n").await.unwrap();
            assert_eq!(read_command(&mut server).await, "PASS secret");
            server.get_mut().write_all(b"+OK auth\r\n").await.unwrap();
            assert_eq!(read_command(&mut server).await, "CAPA");
            server
                .get_mut()
                .write_all(b"+OK capabilities\r\nUIDL\r\nTOP\r\nUSER\r\n.\r\n")
                .await
                .unwrap();
            assert_eq!(read_command(&mut server).await, "STAT");
            server.get_mut().write_all(b"+OK 1 42\r\n").await.unwrap();
            assert_eq!(read_command(&mut server).await, "LIST");
            server
                .get_mut()
                .write_all(b"+OK list\r\n1 42\r\n.\r\n")
                .await
                .unwrap();
            assert_eq!(read_command(&mut server).await, "UIDL");
            server
                .get_mut()
                .write_all(b"+OK uidl\r\n1 stable-id\r\n.\r\n")
                .await
                .unwrap();
            assert_eq!(read_command(&mut server).await, "RETR 1");
            server
                .get_mut()
                .write_all(b"+OK message\r\nSubject: Test\r\n\r\n..leading dot\r\n.\r\n")
                .await
                .unwrap();
            assert_eq!(read_command(&mut server).await, "DELE 1");
            server
                .get_mut()
                .write_all(b"+OK deleted\r\n")
                .await
                .unwrap();
            assert_eq!(read_command(&mut server).await, "RSET");
            server.get_mut().write_all(b"+OK reset\r\n").await.unwrap();
            assert_eq!(read_command(&mut server).await, "NOOP");
            server.get_mut().write_all(b"+OK noop\r\n").await.unwrap();
            assert_eq!(read_command(&mut server).await, "QUIT");
            server.get_mut().write_all(b"+OK bye\r\n").await.unwrap();
        });

        let mut connection = Pop3Connection::new(Box::new(client), Duration::from_secs(1), 1024);
        connection.read_greeting().await.unwrap();
        connection.capabilities = connection.fetch_capabilities().await.unwrap();
        connection.command_auth("USER alice").await.unwrap();
        connection.command_auth("PASS secret").await.unwrap();
        connection.capabilities = connection.fetch_capabilities().await.unwrap();
        assert_eq!(
            connection.status().await.unwrap(),
            Pop3MailboxStatus {
                message_count: 1,
                total_octets: 42
            }
        );
        assert_eq!(
            connection.list().await.unwrap(),
            vec![Pop3MessageInfo {
                sequence_number: 1,
                octets: 42,
                unique_id: Some("stable-id".to_string())
            }]
        );
        let raw = connection.retrieve(1).await.unwrap();
        assert!(raw.ends_with(b".leading dot\r\n"));
        connection.delete(1).await.unwrap();
        connection.reset().await.unwrap();
        connection.noop().await.unwrap();
        connection.quit().await.unwrap();
        server.await.unwrap();
    }

    #[test]
    fn response_and_credentials_reject_protocol_injection() {
        assert!(
            matches!(parse_ok("-ERR denied"), Err(Error::Server(message)) if message == "denied")
        );
        assert!(validate_clean_atom("username", "alice\r\nDELE 1").is_err());
        assert!(validate_clean_atom("password", "secret\0suffix").is_err());
    }

    fn scripted(max_response_bytes: usize) -> (Pop3Connection, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(256 * 1024);
        let connection = Pop3Connection::new(
            Box::new(client),
            Duration::from_millis(200),
            max_response_bytes,
        );
        (connection, server)
    }

    fn assert_unusable<T: std::fmt::Debug>(result: Result<T, Error>) {
        assert!(
            matches!(&result, Err(Error::Network(message)) if message.contains("reconnect")),
            "command unexpectedly reused the session: {result:?}"
        );
    }

    #[tokio::test]
    async fn late_reply_is_not_attributed_to_the_next_command() {
        let (mut connection, server) = scripted(1024);
        let mut server = BufReader::new(server);
        assert!(matches!(
            connection.retrieve(1).await,
            Err(Error::Network(_))
        ));
        assert_eq!(read_command(&mut server).await, "RETR 1");
        server
            .get_mut()
            .write_all(b"+OK message\r\nmessage one\r\n.\r\n+OK\r\n")
            .await
            .unwrap();

        assert_unusable(connection.retrieve(2).await);
        assert_unusable(connection.delete(2).await);
        assert_unusable(connection.quit().await);
        drop(connection);
        assert_eq!(read_command(&mut server).await, "", "bytes were still sent");
    }

    #[tokio::test]
    async fn cancelled_command_makes_the_session_unusable() {
        let (mut connection, _server) = scripted(1024);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), connection.noop())
                .await
                .is_err()
        );
        assert_unusable(connection.noop().await);
    }

    #[tokio::test]
    async fn oversized_body_cannot_supply_the_next_status_line() {
        let (mut connection, mut server) = scripted(16);
        server
            .write_all(b"+OK message\r\n0123456789\r\n0123456789\r\n+OK forged\r\n.\r\n")
            .await
            .unwrap();
        assert!(matches!(
            connection.retrieve(1).await,
            Err(Error::Network(_))
        ));
        assert_unusable(connection.delete(1).await);
    }

    #[tokio::test]
    async fn body_of_exactly_the_response_limit_is_accepted() {
        let (mut connection, mut server) = scripted(8);
        server.write_all(b"+OK\r\n..12345\r\n.\r\n").await.unwrap();
        assert_eq!(connection.retrieve(1).await.unwrap(), b".12345\r\n");
    }

    #[tokio::test]
    async fn rejected_command_keeps_the_session_usable() {
        let (mut connection, mut server) = scripted(1024);
        server
            .write_all(b"-ERR no such message\r\n+OK\r\n")
            .await
            .unwrap();
        assert!(matches!(
            connection.retrieve(9).await,
            Err(Error::Server(_))
        ));
        connection.noop().await.unwrap();
    }

    #[tokio::test]
    async fn unterminated_status_line_fails_at_the_cap_instead_of_buffering() {
        let (mut connection, mut server) = scripted(1024);
        server
            .write_all(&vec![b'x'; MAX_STATUS_LINE_BYTES + 1])
            .await
            .unwrap();
        let error = connection.read_greeting().await.unwrap_err();
        assert!(error.to_string().contains("size limit"), "{error}");
    }

    #[tokio::test]
    async fn long_body_line_is_retrievable_within_the_response_limit() {
        let (mut connection, mut server) = scripted(256 * 1024);
        let line = vec![b'x'; MAX_STATUS_LINE_BYTES * 2];
        server.write_all(b"+OK\r\n").await.unwrap();
        server.write_all(&line).await.unwrap();
        server.write_all(b"\r\n.\r\n").await.unwrap();
        assert_eq!(connection.retrieve(1).await.unwrap().len(), line.len() + 2);
    }

    #[tokio::test]
    async fn bare_lf_is_message_data_and_cannot_end_a_response() {
        let (mut connection, mut server) = scripted(1024);
        server
            .write_all(b"+OK\r\na\n.\n+OK forged\r\n.b\r\n.\r\n+OK real\r\n")
            .await
            .unwrap();
        assert_eq!(
            connection.retrieve(1).await.unwrap(),
            b"a\n.\n+OK forged\r\nb\r\n"
        );
        assert_eq!(connection.command_ok("NOOP").await.unwrap(), "real");
    }

    #[tokio::test]
    async fn uidl_is_probed_when_capa_is_not_implemented() {
        let (mut connection, mut server) = scripted(1024);
        server
            .write_all(
                b"-ERR unknown\r\n+OK\r\n1 42\r\n.\r\n+OK\r\n1 stable-id\r\n.\r\n\
                  +OK 1 42\r\n+OK 1 stable-id\r\n",
            )
            .await
            .unwrap();
        connection.refresh_capabilities().await.unwrap();
        let messages = connection.list().await.unwrap();
        assert_eq!(messages[0].unique_id.as_deref(), Some("stable-id"));
        let info = connection.message_info(1).await.unwrap();
        assert_eq!(info.unique_id.as_deref(), Some("stable-id"));
    }

    #[tokio::test]
    async fn rejected_uidl_probe_means_unsupported_and_is_not_repeated() {
        let (mut connection, mut server) = scripted(1024);
        server
            .write_all(b"-ERR unknown\r\n+OK\r\n1 42\r\n.\r\n-ERR unknown\r\n+OK 1 42\r\n")
            .await
            .unwrap();
        connection.refresh_capabilities().await.unwrap();
        assert_eq!(connection.list().await.unwrap()[0].unique_id, None);
        assert_eq!(connection.message_info(1).await.unwrap().unique_id, None);
    }

    fn plaintext_account(port: u16) -> Pop3AccountConfig {
        Pop3AccountConfig::builder("alice@example.com")
            .credentials(crate::api::Credentials::password("wrong"))
            .server(crate::api::Pop3ServerConfig::plain_text("127.0.0.1", port))
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn rejected_login_is_not_retried_on_other_addresses() {
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addrs = vec![first.local_addr().unwrap(), second.local_addr().unwrap()];
        let server = tokio::spawn(async move {
            let (mut stream, _) = first.accept().await.unwrap();
            stream
                .write_all(b"+OK ready\r\n-ERR no capa\r\n+OK\r\n-ERR denied\r\n")
                .await
                .unwrap();
            stream
        });
        let connector = tls_connector_with_additional_roots(std::iter::empty::<Vec<u8>>()).unwrap();

        let result = Pop3Connection::connect_addrs(
            &plaintext_account(110),
            addrs,
            Duration::from_secs(5),
            1024,
            &connector,
        )
        .await;
        assert!(matches!(result.err(), Some(Error::Auth(message)) if message == "denied"));
        server.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), second.accept())
                .await
                .is_err(),
            "the second address was contacted"
        );
    }

    #[test]
    fn runtime_policy_can_disable_pop3_password_auth() {
        let _guard = crate::test_support::global_state_test_guard();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let result = runtime.block_on(async {
            let config = crate::session::runtime_config();
            config.lock().await.auth.allow_password_auth = Some(false);
            let result = Pop3Connection::connect(&plaintext_account(110)).await;
            config.lock().await.auth.allow_password_auth = None;
            result
        });
        assert!(matches!(
            result.err(),
            Some(Error::InvalidRequest(message)) if message.contains("password authentication")
        ));
    }
}
