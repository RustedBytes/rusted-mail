//! SMTP STARTTLS upgrade that discards nothing silently.
//!
//! lettre keeps its read buffer across the TLS upgrade, so plaintext that an
//! active attacker appends to the `220` reply would be read as if it had
//! arrived over TLS. RFC 3207 section 4.2 requires the client to discard any
//! knowledge that was not obtained from the TLS negotiation itself. The
//! plaintext part of the exchange is therefore driven here, and lettre only
//! ever sees the encrypted stream.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use lettre::transport::smtp::client::AsyncTokioStream;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::error::MailJniError;
use crate::internal_imap::tls::tls_connector_with_additional_roots;

const MAX_PLAINTEXT_REPLY_BYTES: usize = 64 * 1024;
/// lettre waits for a greeting, but RFC 3207 servers do not repeat it.
const SYNTHETIC_GREETING: &[u8] = b"220 STARTTLS complete\r\n";

/// Runs the plaintext greeting, `EHLO`, and `STARTTLS`, then performs the TLS
/// handshake against `host`.
pub(super) async fn upgrade_to_tls(
    mut tcp: TcpStream,
    host: &str,
    hello_name: &str,
    trust_anchors: &[Vec<u8>],
) -> Result<StartTlsStream, MailJniError> {
    let connector = tls_connector_with_additional_roots(trust_anchors)
        .map_err(|error| MailJniError::Network(error.to_string()))?;
    let server_name = ServerName::try_from(host)
        .map_err(|_| MailJniError::InvalidRequest("invalid SMTP TLS server name".to_string()))?
        .to_owned();
    negotiate_starttls(&mut tcp, hello_name).await?;
    let peer = tcp.peer_addr().map_err(network_error)?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(network_error)?;
    Ok(StartTlsStream {
        greeting: SYNTHETIC_GREETING,
        tls,
        peer,
    })
}

async fn negotiate_starttls<S>(stream: &mut S, hello_name: &str) -> Result<(), MailJniError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = Vec::new();
    expect_code(&read_reply(stream, &mut buffer).await?, "220")?;
    write_command(stream, &format!("EHLO {hello_name}\r\n")).await?;
    let hello = read_reply(stream, &mut buffer).await?;
    expect_code(&hello, "250")?;
    let offered = hello
        .iter()
        .skip(1)
        .filter_map(|line| line.get(4..))
        .any(|keyword| keyword.trim().eq_ignore_ascii_case("STARTTLS"));
    if !offered {
        return Err(MailJniError::Server(
            "STARTTLS is not supported on this server".to_string(),
        ));
    }
    write_command(stream, "STARTTLS\r\n").await?;
    expect_code(&read_reply(stream, &mut buffer).await?, "220")?;
    if !buffer.is_empty() {
        return Err(MailJniError::Network(
            "server sent plaintext after accepting STARTTLS".to_string(),
        ));
    }
    Ok(())
}

async fn write_command<S>(stream: &mut S, command: &str) -> Result<(), MailJniError>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(command.as_bytes())
        .await
        .map_err(network_error)?;
    stream.flush().await.map_err(network_error)
}

/// Reads one possibly multi-line reply, leaving any surplus in `buffer`.
async fn read_reply<S>(stream: &mut S, buffer: &mut Vec<u8>) -> Result<Vec<String>, MailJniError>
where
    S: AsyncRead + Unpin,
{
    let mut lines = Vec::new();
    let mut total = 0;
    loop {
        while let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = buffer.drain(..=end).collect();
            total += line.len();
            let line = String::from_utf8_lossy(&line).trim_end().to_string();
            let is_last = line.as_bytes().get(3) != Some(&b'-');
            lines.push(line);
            if is_last {
                return Ok(lines);
            }
        }
        if total + buffer.len() > MAX_PLAINTEXT_REPLY_BYTES {
            return Err(MailJniError::Server("SMTP reply is too large".to_string()));
        }
        let mut chunk = [0_u8; 1024];
        let read = stream.read(&mut chunk).await.map_err(network_error)?;
        if read == 0 {
            return Err(MailJniError::Network(
                "SMTP server closed the connection before TLS".to_string(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn expect_code(reply: &[String], code: &str) -> Result<(), MailJniError> {
    let accepted = reply
        .iter()
        .all(|line| line.get(..3).is_some_and(|value| value == code));
    if accepted {
        Ok(())
    } else {
        Err(MailJniError::Server(reply.join(" ")))
    }
}

fn network_error(error: io::Error) -> MailJniError {
    MailJniError::Network(error.to_string())
}

/// TLS stream that replays a greeting so lettre can start from `EHLO`.
#[derive(Debug)]
pub(super) struct StartTlsStream {
    greeting: &'static [u8],
    tls: TlsStream<TcpStream>,
    peer: SocketAddr,
}

impl AsyncTokioStream for StartTlsStream {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

impl AsyncRead for StartTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.greeting.is_empty() {
            return Pin::new(&mut self.tls).poll_read(cx, buf);
        }
        let (now, later) = self
            .greeting
            .split_at(self.greeting.len().min(buf.remaining()));
        buf.put_slice(now);
        self.greeting = later;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StartTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    async fn run_server(mut server: DuplexStream, starttls_reply: &'static [u8]) {
        let mut request = [0_u8; 256];
        server.write_all(b"220 mx ESMTP\r\n").await.unwrap();
        let read = server.read(&mut request).await.unwrap();
        assert_eq!(&request[..read], b"EHLO client\r\n");
        server
            .write_all(b"250-mx\r\n250-SIZE 1000\r\n250 STARTTLS\r\n")
            .await
            .unwrap();
        let read = server.read(&mut request).await.unwrap();
        assert_eq!(&request[..read], b"STARTTLS\r\n");
        server.write_all(starttls_reply).await.unwrap();
    }

    #[tokio::test]
    async fn starttls_rejects_plaintext_injected_after_acceptance() {
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(run_server(
            server,
            b"220 go\r\n250-mx\r\n250 AUTH LOGIN\r\n",
        ));
        let error = negotiate_starttls(&mut client, "client").await.unwrap_err();
        assert!(error.to_string().contains("plaintext after"), "{error}");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn starttls_accepts_a_clean_exchange_and_reports_refusal() {
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(run_server(server, b"220 go\r\n"));
        negotiate_starttls(&mut client, "client").await.unwrap();
        task.await.unwrap();

        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn(run_server(server, b"454 not now\r\n"));
        assert!(matches!(
            negotiate_starttls(&mut client, "client").await,
            Err(MailJniError::Server(_))
        ));
        task.await.unwrap();
    }
}
