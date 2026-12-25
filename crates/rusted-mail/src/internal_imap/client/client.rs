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
//! If a caller drops a command before its tagged response arrives (or gives
//! up on a timeout), the connection is marked unusable: the late response
//! data could otherwise be attributed to the next command. Later commands
//! fail with [`ClientError::ConnectionClosed`] so callers reconnect.

// RFC 4978 compresses with raw DEFLATE (RFC 1951), without a zlib header.
use async_compression::tokio::bufread::DeflateDecoder as DeflateReadDecoder;
use async_compression::tokio::write::DeflateEncoder as DeflateWriteEncoder;
use bytes::BytesMut;
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, Chain};
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};
use tokio::task::AbortHandle;

use crate::internal_imap::client::error::ClientError;
use imap_core::ast::{Response, Status};
use imap_core::parser::{MAX_LITERAL_SIZE, parse_response};

/// Reply channel for tagged-response delivery.
type TaggedReply = oneshot::Sender<Result<Vec<u8>, ClientError>>;
type PendingCommands = Arc<Mutex<HashMap<String, PendingCommand>>>;
type BoxedReader = Box<dyn AsyncRead + Send + Unpin>;
type BoxedWriter = Box<dyn AsyncWrite + Send + Unpin>;
type CompressedReader = DeflateReadDecoder<BufReader<Chain<Cursor<Vec<u8>>, BoxedReader>>>;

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

/// Ceiling on the untagged response bytes collected for one command.
const MAX_COLLECTED_SIZE: usize = 4 * MAX_FRAME_SIZE;

/// Deadline for a server to answer an IDLE, AUTHENTICATE or literal prompt.
pub(crate) const CONTINUATION_TIMEOUT: Duration = Duration::from_secs(30);

/// A command awaiting its tagged response.
struct PendingCommand {
    reply: TaggedReply,
    untagged: Option<UntaggedCollector>,
}

/// Collects the untagged responses that arrive while a command is running.
/// Unlike the broadcast channel this never drops frames.
struct UntaggedCollector {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    bytes: usize,
}

/// Shared flag recording that a connection can no longer be used.
#[derive(Clone, Default)]
struct ConnectionHealth(Arc<AtomicBool>);

impl ConnectionHealth {
    fn mark_broken(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn is_broken(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// What a server answered while a continuation request was awaited.
pub(crate) enum Progress {
    /// The server sent `+ ...`.
    Continuation,
    /// The command completed without (another) continuation request.
    Completed(Result<Vec<u8>, ClientError>),
}

/// The outstanding tagged response of a sent command. Dropping it before the
/// response arrived marks the connection as unusable.
pub struct PendingReply {
    rx: oneshot::Receiver<Result<Vec<u8>, ClientError>>,
    health: ConnectionHealth,
    settled: bool,
}

impl PendingReply {
    /// Await the tagged response for at most `timeout`.
    pub async fn wait(&mut self, timeout: Duration) -> Result<Vec<u8>, ClientError> {
        tokio::time::timeout(timeout, self.recv())
            .await
            .unwrap_or(Err(ClientError::Timeout))
    }

    async fn recv(&mut self) -> Result<Vec<u8>, ClientError> {
        if self.settled {
            return Err(ClientError::ConnectionClosed);
        }
        let result = (&mut self.rx).await;
        self.settled = true;
        result.unwrap_or(Err(ClientError::ConnectionClosed))
    }

    /// Allow this reply to be dropped without giving up on the connection.
    pub(crate) fn abandon(&mut self) {
        self.settled = true;
    }

    /// Wait for a continuation request or for the command to complete,
    /// whichever comes first. Other untagged frames are skipped.
    pub(crate) async fn progress(
        &mut self,
        events: &mut broadcast::Receiver<Vec<u8>>,
        timeout: Duration,
    ) -> Result<Progress, ClientError> {
        let next = async {
            loop {
                tokio::select! {
                    biased;
                    event = events.recv() => match event {
                        Ok(frame) if frame.starts_with(b"+") => return Ok(Progress::Continuation),
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            return Err(ClientError::ConnectionClosed);
                        }
                        // The continuation may have been missed; do not guess.
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            return Err(ClientError::CommandFailed(
                                "broadcast lagged; continuation may have been missed".into(),
                            ));
                        }
                    },
                    reply = self.recv() => return Ok(Progress::Completed(reply)),
                }
            }
        };
        tokio::time::timeout(timeout, next)
            .await
            .unwrap_or(Err(ClientError::Timeout))
    }

    /// Wait for a `+ ...` continuation request. A tagged response instead
    /// means the server rejected the command (RFC 3501 §2.2.1).
    pub(crate) async fn wait_for_continuation(
        &mut self,
        events: &mut broadcast::Receiver<Vec<u8>>,
        timeout: Duration,
    ) -> Result<(), ClientError> {
        match self.progress(events, timeout).await? {
            Progress::Continuation => Ok(()),
            Progress::Completed(Err(error)) => Err(error),
            Progress::Completed(Ok(_)) => Err(ClientError::CommandFailed(
                "server completed the command without requesting its data".into(),
            )),
        }
    }
}

impl Drop for PendingReply {
    fn drop(&mut self) {
        if !self.settled {
            self.health.mark_broken();
        }
    }
}

/// Items written by [`write_loop`].
enum WriteRequest {
    /// A tagged command. The dispatcher registers `tag` → `reply_tx`
    /// before writing `bytes`, so a fast server can never beat us to the
    /// pending-map insertion.
    Command {
        bytes: Vec<u8>,
        tag: String,
        pending: PendingCommand,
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
    health: ConnectionHealth,
    read_task: AbortHandle,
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
        let health = ConnectionHealth::default();

        let read_task = tokio::spawn(read_loop(
            ReadStream::plain(read_half),
            Arc::clone(&pending_commands),
            event_tx.clone(),
            compression.clone(),
            health.clone(),
            MAX_FRAME_SIZE,
        ))
        .abort_handle();
        tokio::spawn(write_loop(
            WriteStream::plain(write_half),
            write_rx,
            Arc::clone(&pending_commands),
            compression.clone(),
            health.clone(),
        ));

        Self {
            write_tx,
            event_tx,
            compression,
            health,
            read_task,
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

    /// True once the connection failed or a command was abandoned midway, so
    /// that no further command can be issued on it.
    pub fn is_broken(&self) -> bool {
        self.health.is_broken()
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
        let (_tag, mut reply) = self.send_command_async(cmd).await?;
        reply.wait(timeout).await
    }

    /// Run a command and return its tagged frame plus every untagged frame
    /// received while it was running.
    pub async fn execute_collecting(
        &mut self,
        cmd: &str,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), ClientError> {
        self.execute_segments_collecting(&[cmd]).await
    }

    /// Like [`execute_collecting`](Self::execute_collecting) for a command
    /// containing synchronizing literals: every segment but the last ends in
    /// `{n}`, and the next one is sent once the server asks for it.
    pub async fn execute_segments_collecting<S: AsRef<str>>(
        &mut self,
        segments: &[S],
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), ClientError> {
        let Some((first, literals)) = segments.split_first() else {
            return Err(ClientError::CommandFailed("empty command".into()));
        };
        let (tx, mut untagged) = mpsc::unbounded_channel();
        let mut events = self.events();
        let collector = UntaggedCollector { tx, bytes: 0 };
        let (_tag, mut reply) = self
            .send_command_async_inner(first.as_ref(), false, Some(collector))
            .await?;
        for literal in literals {
            reply
                .wait_for_continuation(&mut events, CONTINUATION_TIMEOUT)
                .await?;
            self.send_raw(format!("{}\r\n", literal.as_ref()).into_bytes())
                .await?;
        }
        drop(events);
        let tagged = reply.wait(self.default_timeout).await?;
        let mut frames = Vec::new();
        while let Ok(frame) = untagged.try_recv() {
            frames.push(frame);
        }
        Ok((tagged, frames))
    }

    /// Send a command and return a receiver for its tagged response without
    /// awaiting. Used by long-running commands (e.g. IDLE) where the caller
    /// needs to interleave other I/O before the tagged reply arrives.
    pub async fn send_command_async(
        &mut self,
        cmd: &str,
    ) -> Result<(String, PendingReply), ClientError> {
        self.send_command_async_inner(cmd, false, None).await
    }

    async fn send_command_async_inner(
        &mut self,
        cmd: &str,
        starts_deflate: bool,
        untagged: Option<UntaggedCollector>,
    ) -> Result<(String, PendingReply), ClientError> {
        if self.is_broken() {
            return Err(ClientError::ConnectionClosed);
        }
        let tag = self.next_tag();
        let bytes = format!("{tag} {cmd}\r\n").into_bytes();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteRequest::Command {
                bytes,
                tag: tag.clone(),
                pending: PendingCommand {
                    reply: reply_tx,
                    untagged,
                },
                starts_deflate,
            })
            .await
            .map_err(|_| ClientError::ConnectionClosed)?;
        let reply = PendingReply {
            rx: reply_rx,
            health: self.health.clone(),
            settled: false,
        };
        Ok((tag, reply))
    }

    /// Negotiate RFC 4978 `COMPRESS DEFLATE` and switch this connection to
    /// raw DEFLATE after the tagged `OK`.
    pub async fn compress_deflate(&mut self) -> Result<Vec<u8>, ClientError> {
        if self.compression.is_active() {
            return Ok(Vec::new());
        }
        let (_tag, mut reply) = self
            .send_command_async_inner("COMPRESS DEFLATE", true, None)
            .await?;
        reply.wait(self.default_timeout).await
    }

    /// Returns true once this connection has successfully switched to
    /// raw DEFLATE compression.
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

impl Drop for RawClient {
    fn drop(&mut self) {
        // The read half would otherwise keep the socket open until the
        // server closes it.
        self.read_task.abort();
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

    /// Queue raw bytes without waiting. Returns false if that is impossible.
    pub(crate) fn try_send_raw(&self, bytes: Vec<u8>) -> bool {
        self.write_tx.try_send(WriteRequest::Raw { bytes }).is_ok()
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
        *self = Self::Compressed(DeflateReadDecoder::new(BufReader::new(prefixed)));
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
    Compressed(DeflateWriteEncoder<BoxedWriter>),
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
        *self = Self::Compressed(DeflateWriteEncoder::new(writer));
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
    health: ConnectionHealth,
) {
    while let Some(req) = rx.recv().await {
        if compression.is_active() && !write_half.is_compressed() {
            write_half.enable_deflate();
        }
        let bytes = match req {
            WriteRequest::Command {
                bytes,
                tag,
                pending,
                starts_deflate,
            } => {
                // Register the pending entry BEFORE writing so the read
                // loop cannot miss a match against a fast server reply.
                if starts_deflate {
                    compression.mark_pending(tag.clone()).await;
                }
                pending_commands.lock().await.insert(tag, pending);
                bytes
            }
            WriteRequest::Raw { bytes } => bytes,
        };
        // Checked after registering the command: the read loop marks the
        // connection before draining, so no waiter can be left behind.
        if health.is_broken() || write_half.write_all_and_flush(&bytes).await.is_err() {
            health.mark_broken();
            fail_all_pending(&pending_commands, || ClientError::ConnectionClosed).await;
            break;
        }
    }
}

/// Drain every pending tagged-command waiter, delivering a freshly built
/// error to each. `make_err` is a factory because [`ClientError`] is not
/// `Clone` (it wraps `std::io::Error`).
async fn fail_all_pending(pending: &PendingCommands, make_err: impl Fn() -> ClientError) {
    let mut map = pending.lock().await;
    for (_, pending) in map.drain() {
        let _ = pending.reply.send(Err(make_err()));
    }
}

async fn read_loop(
    mut read_half: ReadStream,
    pending_commands: PendingCommands,
    event_tx: broadcast::Sender<Vec<u8>>,
    compression: CompressionControl,
    health: ConnectionHealth,
    max_frame_size: usize,
) {
    let mut buffer = BytesMut::with_capacity(8192);

    'connection: loop {
        match read_half.read_buf(&mut buffer).await {
            Ok(0) | Err(_) => {
                health.mark_broken();
                fail_all_pending(&pending_commands, || ClientError::ConnectionClosed).await;
                break;
            }
            Ok(_) => {
                // Split complete frames off first and parse them afterwards:
                // the parser cannot tell a truncated response from a
                // malformed one.
                loop {
                    let consumed = match next_frame_len(&buffer) {
                        // Refuse to buffer an incomplete frame past the
                        // ceiling so a frame that never terminates cannot
                        // exhaust memory.
                        Ok(None) if buffer.len() <= max_frame_size => break,
                        Ok(None) | Err(_) => {
                            health.mark_broken();
                            fail_all_pending(&pending_commands, || ClientError::FrameTooLarge {
                                max: max_frame_size,
                            })
                            .await;
                            break 'connection;
                        }
                        Ok(Some(consumed)) => consumed,
                    };
                    let frame = buffer.split_to(consumed).to_vec();
                    let routing = tagged_status(&frame);
                    if compression.handle_tagged_status(&routing).await {
                        let prefetched = buffer.split().to_vec();
                        read_half.enable_deflate(prefetched);
                    }
                    dispatch_frame(routing, frame, &pending_commands, &event_tx, &health).await;
                }
            }
        }
    }
}

/// Length of the complete response at the start of `buffer`, or `None` if
/// more bytes are needed. Literals are skipped by their declared octet count
/// (RFC 3501 §4.3), so their content is never mistaken for a response.
pub(crate) fn next_frame_len(buffer: &[u8]) -> Result<Option<usize>, ClientError> {
    let mut start = 0;
    loop {
        let Some(line_len) = buffer
            .get(start..)
            .and_then(|rest| rest.windows(2).position(|window| window == b"\r\n"))
        else {
            return Ok(None);
        };
        let line = &buffer[start..start + line_len];
        let next = start + line_len + 2;
        // Status and continuation text is free-form and has no literals.
        if start == 0 && !is_untagged_data(line) {
            return Ok(Some(next));
        }
        match literal_suffix(line)? {
            Some(octets) => start = next + octets,
            None => return Ok(Some(next)),
        }
    }
}

fn is_untagged_data(line: &[u8]) -> bool {
    line.strip_prefix(b"* ").is_some_and(|rest| {
        let word = rest.split(|byte| *byte == b' ').next().unwrap_or_default();
        status_keyword(word).is_none()
    })
}

/// Octet count of a `{n}` literal marker at the end of `line`.
fn literal_suffix(line: &[u8]) -> Result<Option<usize>, ClientError> {
    let Some(digits) = line
        .strip_suffix(b"}")
        .and_then(|rest| Some(&rest[rest.iter().rposition(|byte| *byte == b'{')? + 1..]))
        .filter(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
    else {
        return Ok(None);
    };
    std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse::<usize>().ok())
        .filter(|octets| *octets <= MAX_LITERAL_SIZE)
        .map(Some)
        .ok_or(ClientError::FrameTooLarge {
            max: MAX_LITERAL_SIZE,
        })
}

fn status_keyword(word: &[u8]) -> Option<Status> {
    [
        ("OK", Status::Ok),
        ("NO", Status::No),
        ("BAD", Status::Bad),
        ("BYE", Status::Bye),
        ("PREAUTH", Status::PreAuth),
    ]
    .into_iter()
    .find_map(|(name, status)| word.eq_ignore_ascii_case(name.as_bytes()).then_some(status))
}

/// Tag, status and text of a tagged status response.
fn tagged_status(frame: &[u8]) -> Option<(String, Status, String)> {
    if matches!(frame.first(), None | Some(b'*' | b'+')) {
        return None;
    }
    if let Ok((_, Response::Status(status))) = parse_response(frame) {
        return Some((
            status.tag?.to_string(),
            status.status,
            status.text.to_string(),
        ));
    }
    // Text the parser rejects (e.g. not UTF-8) must still complete the command.
    let line = String::from_utf8_lossy(frame);
    let (tag, rest) = line.trim_end().split_once(' ')?;
    let (word, text) = rest.split_once(' ').unwrap_or((rest, ""));
    let status = status_keyword(word.as_bytes())?;
    Some((tag.to_string(), status, text.to_string()))
}

/// Route a parsed frame to either a pending tagged-command future or the
/// broadcast channel. Tagged `NO`/`BAD` responses are converted to
/// [`ClientError::CommandFailed`] here so callers don't have to re-parse.
async fn dispatch_frame(
    routing: Option<(String, Status, String)>,
    frame: Vec<u8>,
    pending_commands: &PendingCommands,
    event_tx: &broadcast::Sender<Vec<u8>>,
    health: &ConnectionHealth,
) {
    if let Some((tag, status, text)) = routing {
        let mut map = pending_commands.lock().await;
        if let Some(pending) = map.remove(&tag) {
            let result = match status {
                Status::Ok => Ok(frame),
                Status::No | Status::Bad => Err(ClientError::CommandFailed(text)),
                Status::Bye => Err(ClientError::ConnectionClosed),
                // PREAUTH is only valid as an untagged greeting; if it
                // somehow appears tagged we surface the raw text.
                Status::PreAuth => Err(ClientError::CommandFailed(text)),
            };
            let _ = pending.reply.send(result);
            return;
        }
    } else if !frame.starts_with(b"+") {
        collect_untagged(&frame, pending_commands, health).await;
    }
    // Untagged or no matching pending entry — broadcast.
    if event_tx.receiver_count() > 0 {
        let _ = event_tx.send(frame);
    }
}

/// Hand an untagged frame to every running command that collects them.
async fn collect_untagged(
    frame: &[u8],
    pending_commands: &PendingCommands,
    health: &ConnectionHealth,
) {
    let mut map = pending_commands.lock().await;
    let mut overflowed = false;
    for collector in map.values_mut().filter_map(|entry| entry.untagged.as_mut()) {
        collector.bytes = collector.bytes.saturating_add(frame.len());
        if collector.bytes > MAX_COLLECTED_SIZE {
            overflowed = true;
        } else {
            let _ = collector.tx.send(frame.to_vec());
        }
    }
    drop(map);
    if overflowed {
        health.mark_broken();
        fail_all_pending(pending_commands, || ClientError::FrameTooLarge {
            max: MAX_COLLECTED_SIZE,
        })
        .await;
    }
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

    async fn deflate_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = DeflateWriteEncoder::new(Vec::new());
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
        let mut compressed_read = DeflateReadDecoder::new(BufReader::new(server_read));
        let noop = String::from_utf8(read_line(&mut compressed_read).await).unwrap();
        assert!(noop.contains("NOOP"));
        let noop_tag = noop.split_whitespace().next().unwrap().to_string();

        let mut compressed_write = DeflateWriteEncoder::new(server_write);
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
        response.extend_from_slice(&deflate_bytes(b"* 1 EXISTS\r\n").await);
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
        pending.lock().await.insert(
            "A0001".to_string(),
            PendingCommand {
                reply: reply_tx,
                untagged: None,
            },
        );

        let max_frame_size = 64;
        let loop_task = tokio::spawn(read_loop(
            ReadStream::plain(client_io),
            Arc::clone(&pending),
            event_tx,
            CompressionControl::default(),
            ConnectionHealth::default(),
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

    /// Every split position must yield the same frames, and literal content
    /// must never be interpreted as a response.
    #[tokio::test]
    async fn test_framing_is_independent_of_read_boundaries() {
        let fetch = b"* 5 FETCH (UID 9 FLAGS (\\Seen) MODSEQ (12) BODY[] {19}\r\nA0001 OK forged\r\n\r\n RFC822.SIZE 19)\r\n";
        let search = b"* SEARCH 2 5 (MODSEQ 917162500)\r\n";
        let mut wire = fetch.to_vec();
        wire.extend_from_slice(search);
        wire.extend_from_slice("A0001 OK terminé\r\n".as_bytes());

        for split in 1..wire.len() {
            let (client_io, mut server_io) = duplex(4096);
            let mut client = RawClient::new(client_io);
            let server = async {
                read_line(&mut server_io).await;
                server_io.write_all(&wire[..split]).await.unwrap();
                // Let the client consume the first part on its own.
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
                server_io.write_all(&wire[split..]).await.unwrap();
            };
            let (result, ()) = tokio::join!(client.execute_collecting("NOOP"), server);
            let (tagged, frames) = result.unwrap();
            assert_eq!(tagged, "A0001 OK terminé\r\n".as_bytes(), "split {split}");
            assert_eq!(frames, [fetch.to_vec(), search.to_vec()], "split {split}");
        }
    }

    #[test]
    fn test_next_frame_len_handles_literals_and_status_text() {
        assert_eq!(next_frame_len(b"* LIST () NIL {3}\r\na").unwrap(), None);
        assert_eq!(
            next_frame_len(b"* LIST () NIL {3}\r\na\r\n\r\n* X").unwrap(),
            Some(24)
        );
        assert_eq!(next_frame_len(b"* OK see {9}\r\n").unwrap(), Some(14));
        assert_eq!(next_frame_len(b"A1 NO see {9}\r\n").unwrap(), Some(15));
        assert!(matches!(
            next_frame_len(b"* 1 FETCH (BODY[] {99999999999999999999999}\r\n"),
            Err(ClientError::FrameTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn test_non_utf8_tagged_text_completes_command() {
        let (client_io, mut server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);
        let server = async {
            read_line(&mut server_io).await;
            server_io.write_all(b"A0001 NO caf\xe9\r\n").await.unwrap();
        };
        let (result, ()) = tokio::join!(client.execute_command("NOOP"), server);
        assert!(matches!(result, Err(ClientError::CommandFailed(text)) if text.starts_with("caf")));
    }

    #[tokio::test]
    async fn test_compressed_stream_is_raw_deflate() {
        let (client_io, mut server_io) = duplex(8192);
        let mut client = RawClient::new(client_io);
        let server = async {
            read_line(&mut server_io).await;
            server_io.write_all(b"A0001 OK active\r\n").await.unwrap();
            // A final, stored (uncompressed) RFC 1951 block written by hand.
            let reply = b"A0002 OK done\r\n";
            let mut first = [0u8; 2];
            server_io.read_exact(&mut first).await.unwrap();
            let len = u16::try_from(reply.len()).unwrap();
            let mut block = vec![1];
            block.extend_from_slice(&len.to_le_bytes());
            block.extend_from_slice(&(!len).to_le_bytes());
            block.extend_from_slice(reply);
            server_io.write_all(&block).await.unwrap();
            first
        };
        let (result, first) = tokio::join!(
            async {
                client.compress_deflate().await?;
                client.execute_command("NOOP").await
            },
            server
        );
        assert_eq!(result.unwrap(), b"A0002 OK done\r\n");
        assert!(
            first[0] != 0x78 || u16::from_be_bytes(first) % 31 != 0,
            "zlib header on the wire: {first:x?}"
        );
    }

    #[tokio::test]
    async fn test_abandoned_command_makes_connection_unusable() {
        let (client_io, _server_io) = duplex(1024);
        let mut client = RawClient::new(client_io);
        assert!(!client.is_broken());

        let cancelled =
            tokio::time::timeout(Duration::from_millis(20), client.execute_command("NOOP")).await;
        assert!(cancelled.is_err());

        assert!(client.is_broken());
        assert!(matches!(
            client.execute_command("NOOP").await,
            Err(ClientError::ConnectionClosed)
        ));
    }

    #[tokio::test]
    async fn test_dropping_client_closes_the_stream() {
        let (client_io, mut server_io) = duplex(1024);
        drop(RawClient::new(client_io));
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), server_io.read(&mut byte))
            .await
            .unwrap();
        assert_eq!(read.unwrap(), 0);
    }
}
