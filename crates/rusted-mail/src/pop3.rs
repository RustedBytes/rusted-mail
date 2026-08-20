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
}

impl Pop3Connection {
    pub(crate) async fn connect(account: &Pop3AccountConfig) -> Result<Self, Error> {
        validate_clean_atom("POP3 username", account.username())?;
        validate_clean_atom("POP3 password", account.password()?)?;

        let runtime = crate::session::runtime_config().lock().await.clone();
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
        let mut last_error = None;
        for addr in addrs {
            match Self::connect_addr(account, addr, timeout, max_response_bytes, &connector).await {
                Ok(connection) => return Ok(connection),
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
        let mut connection = Self {
            reader: BufReader::new(stream),
            timeout,
            max_response_bytes,
            capabilities: Pop3Capabilities::default(),
        };
        connection.read_greeting().await?;

        if mode == Pop3TlsMode::StartTls {
            connection.command_ok("STLS").await?;
            let plain = connection.reader.into_inner();
            let tls = connect_tls(connector, host, plain, timeout).await?;
            connection = Self {
                reader: BufReader::new(Box::new(tls)),
                timeout,
                max_response_bytes,
                capabilities: Pop3Capabilities::default(),
            };
        }

        connection.capabilities = connection.fetch_capabilities().await.unwrap_or_default();
        connection
            .command_auth(&format!("USER {}", account.username()))
            .await?;
        connection
            .command_auth(&format!("PASS {}", account.password()?))
            .await?;
        if let Ok(capabilities) = connection.fetch_capabilities().await {
            connection.capabilities = capabilities;
        }
        Ok(connection)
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

        if self.capabilities.uidl {
            let unique_ids = self.uidl_map().await?;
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
        let unique_id = if self.capabilities.uidl {
            let response = self.command_ok(&format!("UIDL {sequence_number}")).await?;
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
        self.write_command(command).await?;
        let response = self.read_status_line().await?;
        match parse_ok(&response) {
            Ok(value) => Ok(value),
            Err(Error::Server(message)) => Err(Error::Auth(message)),
            Err(error) => Err(error),
        }
    }

    async fn command_ok(&mut self, command: &str) -> Result<String, Error> {
        self.write_command(command).await?;
        let response = self.read_status_line().await?;
        parse_ok(&response)
    }

    async fn command_multiline(&mut self, command: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.command_ok(command).await?;
        let mut lines = Vec::new();
        let mut total = 0usize;
        loop {
            let mut line = self.read_data_line().await?;
            if line == b"." {
                return Ok(lines);
            }
            if line.starts_with(b"..") {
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
        let line = self.read_data_line().await?;
        String::from_utf8(line)
            .map_err(|_| Error::Server("POP3 status line was not UTF-8".to_string()))
    }

    async fn read_data_line(&mut self) -> Result<Vec<u8>, Error> {
        let mut line = Vec::new();
        let timeout = self.timeout;
        let read = with_timeout(
            timeout,
            "POP3 response read",
            self.reader.read_until(b'\n', &mut line),
        )
        .await?
        .map_err(|error| Error::Network(error.to_string()))?;
        if read == 0 {
            return Err(Error::Network("POP3 connection closed".to_string()));
        }
        if line.len() > MAX_STATUS_LINE_BYTES {
            return Err(Error::Network(format!(
                "POP3 line exceeded {MAX_STATUS_LINE_BYTES} bytes"
            )));
        }
        if line.ends_with(b"\n") {
            line.pop();
        }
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

        let mut connection = Pop3Connection {
            reader: BufReader::new(Box::new(client)),
            timeout: Duration::from_secs(1),
            max_response_bytes: 1024,
            capabilities: Pop3Capabilities::default(),
        };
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
}
