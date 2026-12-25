//! IDLE (RFC 2177) — long-poll for unsolicited mailbox events.
//!
//! Lifecycle:
//!
//! 1. [`Session::idle`](crate::internal_imap::client::session::Session) sends `IDLE`, registers
//!    the tag in the dispatcher, and waits for the server's `+ idling`
//!    continuation.
//! 2. The returned [`IdleHandle`] is held by the caller while it consumes
//!    untagged events from the broadcast channel.
//! 3. [`IdleHandle::stop`] sends `DONE\r\n` and awaits the tagged `OK`.
//!
//! ## Refresh
//!
//! Servers MUST forcibly close idle connections after 30 minutes (RFC 2177
//! §3 strongly recommends every 29 minutes). This handle does **not**
//! refresh internally — callers must call [`IdleHandle::stop`] and re-issue
//! [`Session::idle`](crate::internal_imap::client::session::Session) at least every ~28 minutes.

use std::time::Duration;

use crate::internal_imap::client::client::{PendingReply, WriterHandle};
use crate::internal_imap::client::error::ClientError;

/// Handle to an active IDLE session. End it with [`Self::stop`]. Dropping it
/// instead (e.g. when the waiting task is cancelled) queues `DONE`, or marks
/// the connection as unusable if that is not possible.
pub struct IdleHandle {
    writer: WriterHandle,
    reply: PendingReply,
    done_sent: bool,
}

impl IdleHandle {
    pub(crate) fn new(writer: WriterHandle, reply: PendingReply) -> Self {
        Self {
            writer,
            reply,
            done_sent: false,
        }
    }

    /// Send `DONE` and await the tagged `OK`. Times out at
    /// `done_timeout` to avoid blocking forever if the server is wedged.
    pub async fn stop(self) -> Result<(), ClientError> {
        self.stop_with_timeout(Duration::from_secs(30)).await
    }

    /// Like [`Self::stop`] but with a caller-chosen timeout.
    pub async fn stop_with_timeout(mut self, done_timeout: Duration) -> Result<(), ClientError> {
        self.writer.send_raw(b"DONE\r\n".to_vec()).await?;
        self.done_sent = true;
        self.reply.wait(done_timeout).await.map(|_| ())
    }
}

impl Drop for IdleHandle {
    fn drop(&mut self) {
        // Once DONE is queued, new commands may follow it on the wire. If it
        // cannot be queued, dropping `reply` marks the connection as broken.
        if !self.done_sent && self.writer.try_send_raw(b"DONE\r\n".to_vec()) {
            self.reply.abandon();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::internal_imap::client::client::RawClient;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn test_idle_stop_sends_done_and_awaits_ok() {
        let (client_io, mut server_io) = duplex(1024);
        let mut raw = RawClient::new(client_io);

        let writer = raw.writer();
        let (_tag, reply) = raw.send_command_async("IDLE").await.unwrap();
        let handle = IdleHandle::new(writer, reply);

        // Server: read IDLE command, send + idling, then expect DONE, send OK.
        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(cmd.contains("IDLE"));
        let tag = cmd.split_whitespace().next().unwrap().to_string();

        server_io.write_all(b"+ idling\r\n").await.unwrap();

        let stop_task = tokio::spawn(async move { handle.stop().await });

        // Read DONE
        let n = server_io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"DONE\r\n");

        server_io
            .write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes())
            .await
            .unwrap();

        stop_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_dropped_idle_sends_done_and_connection_stays_usable() {
        let (client_io, mut server_io) = duplex(1024);
        let mut raw = RawClient::new(client_io);
        let writer = raw.writer();
        let (_tag, reply) = raw.send_command_async("IDLE").await.unwrap();
        drop(IdleHandle::new(writer, reply));
        assert!(!raw.is_broken());

        let server = async {
            let expected = b"A0001 IDLE\r\nDONE\r\nA0002 NOOP\r\n";
            let mut received = vec![0u8; expected.len()];
            server_io.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            server_io
                .write_all(b"A0001 OK idle done\r\nA0002 OK noop\r\n")
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(raw.execute_command("NOOP"), server);
        assert_eq!(result.unwrap(), b"A0002 OK noop\r\n");
    }
}
