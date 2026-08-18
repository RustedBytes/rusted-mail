//! Async I/O dispatcher: pipelines commands by tag, routes tagged status
//! responses back to the originating future, broadcasts untagged events.
//!
//! ## Routing semantics
//!
//! Each command is assigned a monotonically-increasing tag. The dispatcher
//! parses every frame: tagged status frames go back to the awaiting caller
//! via a `oneshot`; untagged frames (data, status, continuation) go to the
//! broadcast channel. Tagged frames whose status is `NO` or `BAD` are
//! converted to [`ClientError::CommandFailed`] before being delivered, so
//! callers don't need to re-parse the wire bytes to discover failure.
//!
//! ## Cancellation
//!
//! If a caller drops the returned future before the tagged response arrives,
//! the `oneshot::Sender` becomes useless but no resource leak occurs — the
//! pending entry is removed on the next match attempt.

use async_compression::tokio::bufread::ZlibDecoder as ZlibReadDecoder;
use async_compression::tokio::write::ZlibEncoder as ZlibWriteEncoder;
use bytes::BytesMut;
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, Chain};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};

use crate::internal_imap::client::error::ClientError;
use imap_core::ast::{Response, Status};
use imap_core::parser::{MAX_LITERAL_SIZE, parse_response};

/// Reply channel for tagged-response delivery.
type TaggedReply = oneshot::Sender<Result<Vec<u8>, ClientError>>;
type PendingCommands = Arc<Mutex<HashMap<String, TaggedReply>>>;
type BoxedReader = Box<dyn AsyncRead + Send + Unpin>;
type BoxedWriter = Box<dyn AsyncWrite + Send + Unpin>;
type CompressedReader = ZlibReadDecoder<BufReader<Chain<Cursor<Vec<u8>>, BoxedReader>>>;

/// Capacity (number of buffered messages) of the untagged-event broadcast
/// channel. Slow consumers experience [`broadcast::error::RecvError::Lagged`]
/// once they fall this far behind.
const EVENT_CHANNEL_CAP: usize = 1024;

/// Hard ceiling on the bytes buffered for a single in-flight response frame.
/// Bounds the read buffer so a hostile server cannot exhaust memory by
/// streaming a frame that never terminates (e.g. an unterminated quoted
/// string, or a line with no CRLF) — the parser would otherwise keep
/// returning [`ParseError::Incomplete`](imap_core::error::ParseError) while
/// the buffer grows without limit. Sized to admit one maximal literal plus
/// protocol overhead.
const MAX_FRAME_SIZE: usize = MAX_LITERAL_SIZE + 64 * 1024;

/// Items written by [`write_loop`].
enum WriteRequest {
    /// A tagged command. The dispatcher registers `tag` → `reply_tx`
    /// before writing `bytes`, so a fast server can never beat us to the
    /// pending-map insertion.
    Command {
        bytes: Vec<u8>,
        tag: String,
        reply_tx: TaggedReply,
        starts_deflate: bool,
    },
    /// A raw byte sequence. Used for IDLE's `DONE` and continuation
    /// payloads where no tagged response is expected immediately.
    Raw { bytes: Vec<u8> },
}

/// Async dispatcher around a single tokio I/O stream.
pub struct RawClient {
    write_tx: mpsc::Sender<WriteRequest>,
    event_tx: broadcast::Sender<Vec<u8>>,
    compression: CompressionControl,
    tag_counter: u64,
    /// Default per-command deadline applied by [`RawClient::execute_command`].
    pub default_timeout: Duration,
}

impl RawClient {
    /// Wrap an async stream, spawning the background read and write loops.
    /// The stream is split internally; commands are pipelined by tag.
    pub fn new<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (read_half, write_half) = tokio::io::split(stream);
        let (write_tx, write_rx) = mpsc::channel(32);
        let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAP);

        let pending_commands = Arc::new(Mutex::new(HashMap::new()));
        let compression = CompressionControl::default();

        tokio::spawn(read_loop(
            ReadStream::plain(read_half),
            Arc::clone(&pending_commands),
            event_tx.clone(),
            compression.clone(),
            MAX_FRAME_SIZE,
        ));
        tokio::spawn(write_loop(
            WriteStream::plain(write_half),
            write_rx,
            Arc::clone(&pending_commands),
            compression.clone(),
        ));

        Self {
            write_tx,
            event_tx,
            compression,
            tag_counter: 1,
            default_timeout: Duration::from_secs(30),
        }
    }

    /// Subscribe to untagged server frames (data, status, and continuation
    /// responses). Each subscriber gets its own receiver; slow consumers may
    /// observe `Lagged` once they fall behind the channel capacity.
    pub fn events(&self) -> broadcast::Receiver<Vec<u8>> {
        self.event_tx.subscribe()
    }

    /// Allocate a fresh tag. Tags are formatted `A<counter>` and are
    /// monotonically increasing for the lifetime of the connection.
    fn next_tag(&mut self) -> String {
        let tag = format!("A{:04}", self.tag_counter);
        self.tag_counter = self.tag_counter.wrapping_add(1);
        tag
    }

    /// Send `cmd` as a tagged command, await the tagged status response.
    ///
    /// On success returns the raw frame bytes (including the trailing CRLF).
    /// On a `NO`/`BAD` tagged response returns
    /// [`ClientError::CommandFailed`] containing the server's resp-text.
    pub async fn execute_command(&mut self, cmd: &str) -> Result<Vec<u8>, ClientError> {
        self.execute_command_with_timeout(cmd, self.default_timeout)
            .await
    }

    /// Like [`execute_command`](Self::execute_command) but with an explicit
    /// timeout instead of [`default_timeout`](Self::default_timeout).
    pub async fn execute_command_with_timeout(
        &mut self,
        cmd: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>, ClientError> {
        let (_tag, rx) = self.send_command_async(cmd).await?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ClientError::ConnectionClosed),
            Err(_) => Err(ClientError::Timeout),
        }
    }

    /// Send a command and return a receiver for its tagged response without
    /// awaiting. Used by long-running commands (e.g. IDLE) where the caller
    /// needs to interleave other I/O before the tagged reply arrives.
    pub async fn send_command_async(
        &mut self,
        cmd: &str,
    ) -> Result<(String, oneshot::Receiver<Result<Vec<u8>, ClientError>>), ClientError> {
        self.send_command_async_inner(cmd, false).await
    }

    async fn send_command_async_inner(
        &mut self,
        cmd: &str,
        starts_deflate: bool,
    ) -> Result<(String, oneshot::Receiver<Result<Vec<u8>, ClientError>>), ClientError> {
        let tag = self.next_tag();
        let bytes = format!("{tag} {cmd}\r\n").into_bytes();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteRequest::Command {
                bytes,
                tag: tag.clone(),
                reply_tx,
                starts_deflate,
            })
            .await
            .map_err(|_| ClientError::ConnectionClosed)?;
        Ok((tag, reply_rx))
    }

    /// Negotiate RFC 4978 `COMPRESS DEFLATE` and switch this connection to
    /// zlib-wrapped DEFLATE after the tagged `OK`.
    pub async fn compress_deflate(&mut self) -> Result<Vec<u8>, ClientError> {
        if self.compression.is_active() {
            return Ok(Vec::new());
        }
        let (_tag, rx) = self
            .send_command_async_inner("COMPRESS DEFLATE", true)
            .await?;
        match tokio::time::timeout(self.default_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(ClientError::ConnectionClosed),
            Err(_) => Err(ClientError::Timeout),
        }
    }

    /// Returns true once this connection has successfully switched to
    /// zlib-wrapped DEFLATE compression.
    pub fn is_deflate_compressed(&self) -> bool {
        self.compression.is_active()
    }

    /// Send raw bytes on the wire. Used for IDLE's `DONE` and other
    /// continuation payloads where no new tag is allocated.
    pub async fn send_raw(&mut self, bytes: Vec<u8>) -> Result<(), ClientError> {
        self.write_tx
            .send(WriteRequest::Raw { bytes })
            .await
            .map_err(|_| ClientError::ConnectionClosed)
    }

    /// Cheap clone of the write side, suitable for handing to a long-lived
    /// task (e.g. an IDLE handle) so it can send `DONE` without holding a
    /// mutable borrow on the session.
    pub fn writer(&self) -> WriterHandle {
        WriterHandle {
            write_tx: self.write_tx.clone(),
        }
    }
}

/// Cloneable write-only handle to a [`RawClient`]. Used to send raw bytes
/// (e.g. IDLE `DONE`, AUTHENTICATE continuation payloads) from background
/// tasks that don't own the session.
#[derive(Clone)]
pub struct WriterHandle {
    write_tx: mpsc::Sender<WriteRequest>,
}

impl WriterHandle {
    /// Send raw bytes on the connection's write half (e.g. an IDLE `DONE`).
    pub async fn send_raw(&self, bytes: Vec<u8>) -> Result<(), ClientError> {
        self.write_tx
            .send(WriteRequest::Raw { bytes })
            .await
            .map_err(|_| ClientError::ConnectionClosed)
    }
}

#[derive(Clone, Default)]
struct CompressionControl {
    inner: Arc<CompressionControlInner>,
}

#[derive(Default)]
struct CompressionControlInner {
    active: AtomicBool,
    pending_tag: Mutex<Option<String>>,
}

impl CompressionControl {
    fn is_active(&self) -> bool {
        self.inner.active.load(Ordering::Acquire)
    }

    async fn mark_pending(&self, tag: String) {
        *self.inner.pending_tag.lock().await = Some(tag);
    }

    async fn handle_tagged_status(&self, routing: &Option<(String, Status, String)>) -> bool {
        let Some((tag, status, _)) = routing else {
            return false;
        };
        let mut pending = self.inner.pending_tag.lock().await;
        if pending.as_deref() != Some(tag.as_str()) {
            return false;
        }
        *pending = None;
        if matches!(status, Status::Ok) {
            self.inner.active.store(true, Ordering::Release);
            return true;
        }
        false
    }
}

enum ReadStream {
    Plain(BoxedReader),
    Compressed(CompressedReader),
    Closed,
}

impl ReadStream {
    fn plain<R>(read_half: R) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
    {
        Self::Plain(Box::new(read_half))
    }

    fn enable_deflate(&mut self, prefetched: Vec<u8>) {
        let Self::Plain(reader) = std::mem::replace(self, Self::Closed) else {
            return;
        };
        let prefixed = Cursor::new(prefetched).chain(reader);
        *self = Self::Compressed(ZlibReadDecoder::new(BufReader::new(prefixed)));
    }

    async fn read_buf(&mut self, buffer: &mut BytesMut) -> std::io::Result<usize> {
        match self {
            Self::Plain(reader) => reader.read_buf(buffer).await,
            Self::Compressed(reader) => reader.read_buf(buffer).await,
            Self::Closed => Ok(0),
        }
    }
}

enum WriteStream {
    Plain(BoxedWriter),
    Compressed(ZlibWriteEncoder<BoxedWriter>),
    Closed,
}

impl WriteStream {
    fn plain<W>(write_half: W) -> Self
    where
        W: AsyncWrite + Send + Unpin + 'static,
    {
        Self::Plain(Box::new(write_half))
    }

    fn is_compressed(&self) -> bool {
        matches!(self, Self::Compressed(_))
    }

    fn enable_deflate(&mut self) {
        let Self::Plain(writer) = std::mem::replace(self, Self::Closed) else {
            return;
        };
        *self = Self::Compressed(ZlibWriteEncoder::new(writer));
    }

    async fn write_all_and_flush(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(writer) => {
                writer.write_all(bytes).await?;
                writer.flush().await
            }
            Self::Compressed(writer) => {
                writer.write_all(bytes).await?;
                writer.flush().await
            }
            Self::Closed => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "write stream is closed",
            )),
        }
    }
}

async fn write_loop(
    mut write_half: WriteStream,
    mut rx: mpsc::Receiver<WriteRequest>,
    pending_commands: PendingCommands,
    compression: CompressionControl,
) {
    while let Some(req) = rx.recv().await {
        if compression.is_active() && !write_half.is_compressed() {
            write_half.enable_deflate();
        }
        match req {
            WriteRequest::Command {
                bytes,
                tag,
                reply_tx,
                starts_deflate,
            } => {
                // Register the pending entry BEFORE writing so the read
                // loop cannot miss a match against a fast server reply.
                if starts_deflate {
                    compression.mark_pending(tag.clone()).await;
                }
                pending_commands.lock().await.insert(tag, reply_tx);
                if write_half.write_all_and_flush(&bytes).await.is_err() {
                    break;
                }
            }
            WriteRequest::Raw { bytes } => {
                if write_half.write_all_and_flush(&bytes).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Drain every pending tagged-command waiter, delivering a freshly built
/// error to each. `make_err` is a factory because [`ClientError`] is not
/// `Clone` (it wraps `std::io::Error`).
async fn fail_all_pending(pending: &PendingCommands, make_err: impl Fn() -> ClientError) {
    let mut map = pending.lock().await;
    for (_, tx) in map.drain() {
        let _ = tx.send(Err(make_err()));
    }
}

async fn read_loop(
    mut read_half: ReadStream,
    pending_commands: PendingCommands,
    event_tx: broadcast::Sender<Vec<u8>>,
    compression: CompressionControl,
    max_frame_size: usize,
) {
    let mut buffer = BytesMut::with_capacity(8192);

    loop {
        match read_half.read_buf(&mut buffer).await {
            Ok(0) => {
                // EOF: notify any pending commands that we're closing.
                fail_all_pending(&pending_commands, || ClientError::ConnectionClosed).await;
                break;
            }
            Ok(_) => {
                while !buffer.is_empty() {
                    // Extract owned routing info from the parse so we can
                    // mutate the buffer afterwards.
                    let routing = match parse_response(&buffer) {
                        Ok((remaining, response)) => {
                            let consumed = buffer.len() - remaining.len();
                            let routing = match &response {
                                Response::Status(s) => s
                                    .tag
                                    .map(|tag| (tag.to_string(), s.status, s.text.to_string())),
                                _ => None,
                            };
                            (consumed, routing)
                        }
                        Err(imap_core::error::ParseError::Incomplete) => break,
                        Err(_) => {
                            // Unknown extension data can be syntactically
                            // unsupported by the parser while still being a
                            // complete IMAP line. Broadcast that raw line so
                            // higher layers can handle extension-specific
                            // payloads such as RFC 7162 FETCH MODSEQ.
                            let Some(consumed) = find_crlf_frame_len(&buffer) else {
                                buffer.clear();
                                break;
                            };
                            let frame = buffer.split_to(consumed).to_vec();
                            dispatch_frame(None, frame, &pending_commands, &event_tx).await;
                            continue;
                        }
                    };
                    let (consumed, routing) = routing;
                    let frame = buffer.split_to(consumed).to_vec();
                    if compression.handle_tagged_status(&routing).await {
                        let prefetched = buffer.split().to_vec();
                        read_half.enable_deflate(prefetched);
                    }
                    dispatch_frame(routing, frame, &pending_commands, &event_tx).await;
                }

                // Complete frames have been split off; any residue is a single
                // still-incomplete frame. Refuse to buffer it past the ceiling
                // so a server streaming a never-terminating frame cannot
                // exhaust memory.
                if buffer.len() > max_frame_size {
                    fail_all_pending(&pending_commands, || ClientError::FrameTooLarge {
                        max: max_frame_size,
                    })
                    .await;
                    break;
                }
            }
            Err(_) => {
                fail_all_pending(&pending_commands, || ClientError::ConnectionClosed).await;
                break;
            }
        }
    }
}

fn find_crlf_frame_len(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|index| index + 2)
}

/// Route a parsed frame to either a pending tagged-command future or the
/// broadcast channel. Tagged `NO`/`BAD` responses are converted to
/// [`ClientError::CommandFailed`] here so callers don't have to re-parse.
async fn dispatch_frame(
    routing: Option<(String, Status, String)>,
    frame: Vec<u8>,
    pending_commands: &PendingCommands,
    event_tx: &broadcast::Sender<Vec<u8>>,
) {
    if let Some((tag, status, text)) = routing {
        let mut map = pending_commands.lock().await;
        if let Some(tx) = map.remove(&tag) {
            let result = match status {
                Status::Ok => Ok(frame),
                Status::No | Status::Bad => Err(ClientError::CommandFailed(text)),
                Status::Bye => Err(ClientError::ConnectionClosed),
                // PREAUTH is only valid as an untagged greeting; if it
                // somehow appears tagged we surface the raw text.
                Status::PreAuth => Err(ClientError::CommandFailed(text)),
            };
            let _ = tx.send(result);
            return;
        }
    }
    // Untagged or no matching pending entry — broadcast.
    let _ = event_tx.send(frame);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    async fn read_line<R>(reader: &mut R) -> Vec<u8>
    where
        R: AsyncRead + Unpin,
    {
        let mut bytes = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let read = reader.read(&mut byte).await.unwrap();
            assert_ne!(read, 0, "stream closed before CRLF");
            bytes.push(byte[0]);
            if bytes.ends_with(b"\r\n") {
                return bytes;
            }
        }
    }

    async fn zlib_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibWriteEncoder::new(Vec::new());
        encoder.write_all(bytes).await.unwrap();
        encoder.shutdown().await.unwrap();
        encoder.into_inner()
    }

    #[tokio::test]
    async fn test_tagged_response_matching() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);

        let command_task = tokio::spawn(async move { client.execute_command("NOOP").await });

        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let cmd = String::from_utf8_lossy(&buf[..n]);
        assert!(cmd.contains("NOOP"));
        let tag = cmd.split_whitespace().next().unwrap();

        server_io
            .write_all(format!("{tag} OK NOOP completed\r\n").as_bytes())
            .await
            .unwrap();

        let result = command_task.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&result).contains("OK"));
    }

    #[tokio::test]
    async fn test_no_response_becomes_error() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);

        let command_task = tokio::spawn(async move { client.execute_command("LOGIN x y").await });

        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let tag = String::from_utf8_lossy(&buf[..n])
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        server_io
            .write_all(format!("{tag} NO authentication failed\r\n").as_bytes())
            .await
            .unwrap();

        let result = command_task.await.unwrap();
        match result {
            Err(ClientError::CommandFailed(text)) => {
                assert_eq!(text, "authentication failed");
            }
            other => panic!("expected CommandFailed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_bad_response_becomes_error() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);

        let command_task = tokio::spawn(async move { client.execute_command("BOGUS").await });

        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let tag = String::from_utf8_lossy(&buf[..n])
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        server_io
            .write_all(format!("{tag} BAD unknown command\r\n").as_bytes())
            .await
            .unwrap();

        let result = command_task.await.unwrap();
        assert!(matches!(result, Err(ClientError::CommandFailed(_))));
    }

    #[tokio::test]
    async fn test_untagged_event_broadcasting() {
        let (client_io, mut server_io) = duplex(1024);
        let client = RawClient::new(client_io);
        let mut events = client.events();

        server_io.write_all(b"* 5 EXISTS\r\n").await.unwrap();

        let event = events.recv().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&event), "* 5 EXISTS\r\n");
    }

    #[tokio::test]
    async fn test_partial_read_reassembly() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);

        let command_task = tokio::spawn(async move { client.execute_command("NOOP").await });

        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let tag = String::from_utf8_lossy(&buf[..n])
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();

        let response = format!("{tag} OK NOOP completed\r\n");
        for byte in response.as_bytes() {
            server_io.write_all(&[*byte]).await.unwrap();
            tokio::task::yield_now().await;
        }

        let result = command_task.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&result).contains("OK"));
    }

    #[tokio::test]
    async fn test_command_timeout() {
        let (client_io, _server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);
        client.default_timeout = Duration::from_millis(50);

        let result = client.execute_command("NOOP").await;
        assert!(matches!(result, Err(ClientError::Timeout)));
    }

    #[tokio::test]
    async fn test_search_parsing() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);
        let mut events = client.events();

        let command_task =
            tokio::spawn(async move { client.execute_command("SEARCH FROM \"alice\"").await });

        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let cmd = String::from_utf8_lossy(&buf[..n]);
        let tag = cmd.split_whitespace().next().unwrap();

        server_io.write_all(b"* SEARCH 1 2 3\r\n").await.unwrap();
        server_io
            .write_all(format!("{tag} OK SEARCH completed\r\n").as_bytes())
            .await
            .unwrap();

        let _result = command_task.await.unwrap().unwrap();

        let event = events.recv().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&event), "* SEARCH 1 2 3\r\n");
    }

    #[tokio::test]
    async fn test_unknown_untagged_line_does_not_drop_tagged_response() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);
        let mut events = client.events();

        let command_task =
            tokio::spawn(async move { client.execute_command("EXAMINE INBOX").await });

        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        let cmd = String::from_utf8_lossy(&buf[..n]);
        let tag = cmd.split_whitespace().next().unwrap().to_string();

        server_io
            .write_all(
                format!("* 4 FETCH (UID 9 MODSEQ (888))\r\n{tag} OK EXAMINE completed\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();

        let result = command_task.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&result).contains("EXAMINE completed"));
        let event = events.recv().await.unwrap();
        assert_eq!(
            String::from_utf8_lossy(&event),
            "* 4 FETCH (UID 9 MODSEQ (888))\r\n"
        );
    }

    #[tokio::test]
    async fn test_send_raw() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);

        client.send_raw(b"DONE\r\n".to_vec()).await.unwrap();

        let mut buf = [0u8; 1024];
        let n = server_io.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"DONE\r\n");
    }

    #[tokio::test]
    async fn test_compress_deflate_switches_subsequent_io() {
        let (client_io, mut server_io) = duplex(8192);
        let mut client = RawClient::new(client_io);

        let client_task = tokio::spawn(async move {
            client.compress_deflate().await?;
            assert!(client.is_deflate_compressed());
            client.execute_command("NOOP").await
        });

        let command = String::from_utf8(read_line(&mut server_io).await).unwrap();
        assert!(command.contains("COMPRESS DEFLATE"));
        let compress_tag = command.split_whitespace().next().unwrap().to_string();
        server_io
            .write_all(format!("{compress_tag} OK DEFLATE active\r\n").as_bytes())
            .await
            .unwrap();

        let (server_read, server_write) = tokio::io::split(server_io);
        let mut compressed_read = ZlibReadDecoder::new(BufReader::new(server_read));
        let noop = String::from_utf8(read_line(&mut compressed_read).await).unwrap();
        assert!(noop.contains("NOOP"));
        let noop_tag = noop.split_whitespace().next().unwrap().to_string();

        let mut compressed_write = ZlibWriteEncoder::new(server_write);
        compressed_write
            .write_all(format!("{noop_tag} OK NOOP completed\r\n").as_bytes())
            .await
            .unwrap();
        compressed_write.flush().await.unwrap();

        let result = client_task.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&result).contains("NOOP completed"));
    }

    #[tokio::test]
    async fn test_compress_deflate_preserves_prefetched_compressed_bytes() {
        let (client_io, mut server_io) = duplex(8192);
        let mut client = RawClient::new(client_io);

        let client_task = tokio::spawn(async move {
            let mut events = client.events();
            client.compress_deflate().await?;
            events
                .recv()
                .await
                .map_err(|_| ClientError::ConnectionClosed)
        });

        let command = String::from_utf8(read_line(&mut server_io).await).unwrap();
        let tag = command.split_whitespace().next().unwrap();
        let mut response = format!("{tag} OK DEFLATE active\r\n").into_bytes();
        response.extend_from_slice(&zlib_bytes(b"* 1 EXISTS\r\n").await);
        server_io.write_all(&response).await.unwrap();

        let event = client_task.await.unwrap().unwrap();
        assert_eq!(String::from_utf8_lossy(&event), "* 1 EXISTS\r\n");
    }

    #[tokio::test]
    async fn test_connection_closed_on_eof() {
        let (client_io, server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);
        client.default_timeout = Duration::from_secs(1);

        let task = tokio::spawn(async move { client.execute_command("NOOP").await });
        // Give the command time to register, then drop the server side.
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(server_io);

        let result = task.await.unwrap();
        assert!(matches!(
            result,
            Err(ClientError::ConnectionClosed | ClientError::Timeout)
        ));
    }

    #[tokio::test]
    async fn test_connection_closed_immediate() {
        let (client_io, server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);
        drop(server_io);

        let result = client.execute_command("NOOP").await;
        assert!(matches!(
            result,
            Err(ClientError::ConnectionClosed | ClientError::Timeout)
        ));
    }

    #[tokio::test]
    async fn test_unterminated_frame_is_bounded() {
        // A server that streams a frame which never terminates (no CRLF)
        // must not grow the read buffer without limit. Drive `read_loop`
        // directly with a tiny ceiling so the test stays fast — exercising
        // the real 64 MiB `MAX_FRAME_SIZE` would allocate 64 MiB.
        let (client_io, mut server_io) = duplex(8192);

        let pending: PendingCommands = Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, _event_rx) = broadcast::channel(EVENT_CHANNEL_CAP);

        let (reply_tx, reply_rx) = oneshot::channel();
        pending.lock().await.insert("A0001".to_string(), reply_tx);

        let max_frame_size = 64;
        let loop_task = tokio::spawn(read_loop(
            ReadStream::plain(client_io),
            Arc::clone(&pending),
            event_tx,
            CompressionControl::default(),
            max_frame_size,
        ));

        // Valid resp-text bytes that never reach a CRLF -> parser stays
        // `Incomplete` while the buffer grows past the ceiling.
        server_io.write_all(b"* OK ").await.unwrap();
        server_io
            .write_all(&vec![b'a'; max_frame_size * 2])
            .await
            .unwrap();

        let result = reply_rx.await.unwrap();
        assert!(
            matches!(result, Err(ClientError::FrameTooLarge { max }) if max == max_frame_size),
            "expected FrameTooLarge, got {result:?}"
        );
        // The loop must terminate rather than spin on the oversized buffer.
        loop_task.await.unwrap();
    }
}
