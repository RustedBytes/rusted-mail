//! Async Python adapter for [`rusted_mail`].
//!
//! The public Python package is implemented in `python/rusted_mail`. This
//! crate provides its private `_rusted_mail` extension module and translates
//! Rust futures into native `asyncio` awaitables.

#![warn(missing_docs)]
#![warn(rustdoc::broken_intra_doc_links)]
// PyO3 extracts Python arguments into owned `PyRef` guards. Passing those
// guards by value is part of the generated method boundary, not needless API
// ownership.
#![allow(clippy::needless_pass_by_value)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyModule};
use rusted_mail::api::SendAndSaveResult;
use rusted_mail::{
    AccountConfig, Attachment, BodyOptions, Credentials, Error, ErrorCode, FetchOptions,
    ImapSession, JmapAccountConfig, JmapEmailQuery, JmapSession, MailEngine, Message, MessageSet,
    Pop3AccountConfig, Pop3ServerConfig, Pop3Session, Pop3TlsMode, SearchOptions, ServerConfig,
    TlsMode,
};
use serde::Serialize;
use tokio::sync::RwLock;

create_exception!(
    _rusted_mail,
    NativeMailError,
    PyException,
    "Internal exception carrying a stable mail error code and message."
);

fn error_code(code: &ErrorCode) -> &'static str {
    match code {
        ErrorCode::Network => "NETWORK",
        ErrorCode::Tls => "TLS",
        ErrorCode::Auth => "AUTH",
        ErrorCode::UnsupportedAuth => "UNSUPPORTED_AUTH",
        ErrorCode::Crypto => "CRYPTO",
        ErrorCode::InvalidRequest => "INVALID_REQUEST",
        ErrorCode::NotFound => "NOT_FOUND",
        ErrorCode::Cancelled => "CANCELLED",
        ErrorCode::Server => "SERVER",
        _ => "INTERNAL",
    }
}

fn py_error(error: Error) -> PyErr {
    let public = error.public();
    NativeMailError::new_err((error_code(&public.code), public.message))
}

fn encode<T: Serialize>(value: &T) -> PyResult<String> {
    serde_json::to_string(value).map_err(|error| {
        py_error(Error::Internal(format!(
            "failed to encode Python response: {error}"
        )))
    })
}

fn encode_request<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value)
        .map_err(|error| Error::Internal(format!("failed to encode Python request: {error}")))
}

fn future_json<T, F>(py: Python<'_>, future: F) -> PyResult<Bound<'_, PyAny>>
where
    T: Serialize + Send + 'static,
    F: Future<Output = Result<T, Error>> + Send + 'static,
{
    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        let value = future.await.map_err(py_error)?;
        encode(&value)
    })
}

fn future_encoded<F>(py: Python<'_>, future: F) -> PyResult<Bound<'_, PyAny>>
where
    F: Future<Output = Result<String, Error>> + Send + 'static,
{
    pyo3_async_runtimes::tokio::future_into_py(py, async move { future.await.map_err(py_error) })
}

#[pyclass(name = "Credentials", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyCredentials {
    inner: Credentials,
}

#[pymethods]
impl PyCredentials {
    #[staticmethod]
    fn password(secret: String) -> Self {
        Self {
            inner: Credentials::password(secret),
        }
    }

    #[staticmethod]
    fn oauth(access_token: String) -> Self {
        Self {
            inner: Credentials::oauth(access_token),
        }
    }
}

#[pyclass(name = "ServerConfig", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyServerConfig {
    inner: ServerConfig,
}

#[pymethods]
impl PyServerConfig {
    #[new]
    #[pyo3(signature = (host, port, tls_mode, timeout_seconds=30.0))]
    fn new(host: String, port: u16, tls_mode: &str, timeout_seconds: f64) -> PyResult<Self> {
        let tls = match tls_mode {
            "TLS" => TlsMode::Tls,
            "START_TLS" => TlsMode::StartTls,
            _ => {
                return Err(py_error(Error::InvalidRequest(
                    "tls_mode must be TLS or START_TLS".to_string(),
                )));
            }
        };
        let timeout = seconds(timeout_seconds)?;
        let inner = ServerConfig::new(host, port, tls)
            .timeout(timeout)
            .map_err(py_error)?;
        Ok(Self { inner })
    }
}

#[pyclass(name = "Pop3ServerConfig", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyPop3ServerConfig {
    inner: Pop3ServerConfig,
}

#[pymethods]
impl PyPop3ServerConfig {
    #[new]
    #[pyo3(signature = (host, port, tls_mode="TLS", timeout_seconds=30.0))]
    fn new(host: String, port: u16, tls_mode: &str, timeout_seconds: f64) -> PyResult<Self> {
        let tls = match tls_mode {
            "TLS" => Pop3TlsMode::Tls,
            "START_TLS" => Pop3TlsMode::StartTls,
            "PLAIN_TEXT" => Pop3TlsMode::PlainText,
            _ => {
                return Err(py_error(Error::InvalidRequest(
                    "tls_mode must be TLS, START_TLS, or PLAIN_TEXT".to_string(),
                )));
            }
        };
        let inner = Pop3ServerConfig::new(host, port, tls)
            .timeout(seconds(timeout_seconds)?)
            .map_err(py_error)?;
        Ok(Self { inner })
    }
}

#[pyclass(name = "AccountConfig", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyAccountConfig {
    inner: AccountConfig,
}

#[pymethods]
impl PyAccountConfig {
    #[new]
    #[pyo3(signature = (email, credentials, imap, username=None, smtp=None))]
    fn new(
        email: String,
        credentials: PyRef<'_, PyCredentials>,
        imap: PyRef<'_, PyServerConfig>,
        username: Option<String>,
        smtp: Option<PyRef<'_, PyServerConfig>>,
    ) -> PyResult<Self> {
        let mut builder = AccountConfig::builder(email).credentials(credentials.inner.clone());
        if let Some(username) = username {
            builder = builder.username(username);
        }
        builder = builder.imap(imap.inner.clone());
        if let Some(smtp) = smtp {
            builder = builder.smtp(smtp.inner.clone());
        }
        Ok(Self {
            inner: builder.build().map_err(py_error)?,
        })
    }
}

#[pyclass(name = "Pop3AccountConfig", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyPop3AccountConfig {
    inner: Pop3AccountConfig,
}

#[pymethods]
impl PyPop3AccountConfig {
    #[new]
    #[pyo3(signature = (email, credentials, server, username=None))]
    fn new(
        email: String,
        credentials: PyRef<'_, PyCredentials>,
        server: PyRef<'_, PyPop3ServerConfig>,
        username: Option<String>,
    ) -> PyResult<Self> {
        let mut builder = Pop3AccountConfig::builder(email)
            .credentials(credentials.inner.clone())
            .server(server.inner.clone());
        if let Some(username) = username {
            builder = builder.username(username);
        }
        Ok(Self {
            inner: builder.build().map_err(py_error)?,
        })
    }
}

#[pyclass(name = "JmapAccountConfig", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyJmapAccountConfig {
    inner: JmapAccountConfig,
}

#[pymethods]
impl PyJmapAccountConfig {
    #[new]
    #[pyo3(signature = (url, credentials, username=None, timeout_seconds=30.0, trusted_hosts=Vec::new(), default_account_id=None))]
    fn new(
        url: String,
        credentials: PyRef<'_, PyCredentials>,
        username: Option<String>,
        timeout_seconds: f64,
        trusted_hosts: Vec<String>,
        default_account_id: Option<String>,
    ) -> PyResult<Self> {
        let mut builder = JmapAccountConfig::builder(url)
            .credentials(credentials.inner.clone())
            .timeout(seconds(timeout_seconds)?);
        if let Some(username) = username {
            builder = builder.username(username);
        }
        for host in trusted_hosts {
            builder = builder.trusted_host(host);
        }
        if let Some(account_id) = default_account_id {
            builder = builder.default_account_id(account_id);
        }
        Ok(Self {
            inner: builder.build().map_err(py_error)?,
        })
    }
}

#[pyclass(name = "FetchOptions", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyFetchOptions(FetchOptions);

#[pymethods]
impl PyFetchOptions {
    #[new]
    #[pyo3(signature = (uid_set, mailbox="INBOX".to_string(), limit=100, include_preview=true))]
    fn new(uid_set: String, mailbox: String, limit: usize, include_preview: bool) -> Self {
        Self(
            FetchOptions::new(uid_set)
                .mailbox(mailbox)
                .limit(limit)
                .include_preview(include_preview),
        )
    }
}

#[pyclass(name = "BodyOptions", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyBodyOptions(BodyOptions);

#[pymethods]
impl PyBodyOptions {
    #[new]
    #[pyo3(signature = (mailbox="INBOX".to_string(), mark_seen=false, include_raw=false))]
    fn new(mailbox: String, mark_seen: bool, include_raw: bool) -> Self {
        Self(
            BodyOptions::default()
                .mailbox(mailbox)
                .mark_seen(mark_seen)
                .include_raw(include_raw),
        )
    }
}

#[pyclass(name = "SearchOptions", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PySearchOptions(SearchOptions);

#[pymethods]
impl PySearchOptions {
    #[new]
    #[pyo3(signature = (mailbox="INBOX".to_string(), query=String::new(), from_=None, to=None, subject=None, text=None, seen=None))]
    fn new(
        mailbox: String,
        query: String,
        from_: Option<String>,
        to: Option<String>,
        subject: Option<String>,
        text: Option<String>,
        seen: Option<bool>,
    ) -> Self {
        let mut options = SearchOptions::new().mailbox(mailbox).query(query);
        if let Some(value) = from_ {
            options = options.from(value);
        }
        if let Some(value) = to {
            options = options.to(value);
        }
        if let Some(value) = subject {
            options = options.subject(value);
        }
        if let Some(value) = text {
            options = options.text(value);
        }
        if let Some(value) = seen {
            options = options.seen(value);
        }
        Self(options)
    }
}

#[pyclass(name = "MessageSet", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyMessageSet(MessageSet);

#[pymethods]
impl PyMessageSet {
    #[new]
    fn new(mailbox: String, uid_set: String) -> Self {
        Self(MessageSet::new(mailbox, uid_set))
    }
}

#[pyclass(name = "JmapEmailQuery", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyJmapEmailQuery(JmapEmailQuery);

#[pymethods]
impl PyJmapEmailQuery {
    #[new]
    #[pyo3(signature = (in_mailbox=None, text=None, from_=None, to=None, subject=None, has_attachment=None))]
    fn new(
        in_mailbox: Option<String>,
        text: Option<String>,
        from_: Option<String>,
        to: Option<String>,
        subject: Option<String>,
        has_attachment: Option<bool>,
    ) -> Self {
        let mut query = JmapEmailQuery::new();
        if let Some(value) = in_mailbox {
            query = query.in_mailbox(value);
        }
        if let Some(value) = text {
            query = query.text(value);
        }
        if let Some(value) = from_ {
            query = query.from(value);
        }
        if let Some(value) = to {
            query = query.to(value);
        }
        if let Some(value) = subject {
            query = query.subject(value);
        }
        if let Some(value) = has_attachment {
            query = query.has_attachment(value);
        }
        Self(query)
    }
}

#[pyclass(name = "Attachment", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyAttachment(Attachment);

#[pymethods]
impl PyAttachment {
    #[staticmethod]
    #[pyo3(signature = (filename, content_type, content, content_id=None))]
    fn from_bytes(
        filename: String,
        content_type: String,
        content: Vec<u8>,
        content_id: Option<String>,
    ) -> Self {
        let mut attachment = Attachment::bytes(filename, content_type, content);
        if let Some(content_id) = content_id {
            attachment = attachment.inline(content_id);
        }
        Self(attachment)
    }

    #[staticmethod]
    #[pyo3(signature = (filename, content_type, path, content_id=None))]
    fn from_path(
        filename: String,
        content_type: String,
        path: PathBuf,
        content_id: Option<String>,
    ) -> Self {
        let mut attachment = Attachment::path(filename, content_type, path);
        if let Some(content_id) = content_id {
            attachment = attachment.inline(content_id);
        }
        Self(attachment)
    }
}

#[pyclass(name = "Message", frozen, skip_from_py_object)]
#[derive(Clone)]
struct PyMessage(Message);

#[pymethods]
impl PyMessage {
    #[new]
    #[pyo3(signature = (to, subject, text=None, html=None, from_=None, cc=Vec::new(), bcc=Vec::new(), reply_to=Vec::new(), attachments=Vec::new()))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        to: Vec<String>,
        subject: String,
        text: Option<String>,
        html: Option<String>,
        from_: Option<String>,
        cc: Vec<String>,
        bcc: Vec<String>,
        reply_to: Vec<String>,
        attachments: Vec<PyRef<'_, PyAttachment>>,
    ) -> PyResult<Self> {
        let mut builder = Message::builder().subject(subject);
        if let Some(value) = from_ {
            builder = builder.from(value);
        }
        for value in to {
            builder = builder.to(value);
        }
        for value in cc {
            builder = builder.cc(value);
        }
        for value in bcc {
            builder = builder.bcc(value);
        }
        for value in reply_to {
            builder = builder.reply_to(value);
        }
        if let Some(value) = text {
            builder = builder.text(value);
        }
        if let Some(value) = html {
            builder = builder.html(value);
        }
        for attachment in attachments {
            builder = builder.attachment(attachment.0.clone());
        }
        Ok(Self(builder.build().map_err(py_error)?))
    }
}

fn seconds(value: f64) -> PyResult<Duration> {
    if !value.is_finite() || value <= 0.0 {
        return Err(py_error(Error::InvalidRequest(
            "timeout_seconds must be finite and greater than zero".to_string(),
        )));
    }
    Duration::try_from_secs_f64(value).map_err(|_| {
        py_error(Error::InvalidRequest(
            "timeout_seconds is too large".to_string(),
        ))
    })
}

#[pyclass(name = "MailEngine", skip_from_py_object)]
#[derive(Clone, Default)]
struct PyMailEngine {
    inner: MailEngine,
}

#[pymethods]
impl PyMailEngine {
    #[new]
    fn new() -> Self {
        Self {
            inner: MailEngine::new(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (timeout_seconds=None, max_attachment_bytes=None, log_level=None))]
    fn create(
        py: Python<'_>,
        timeout_seconds: Option<f64>,
        max_attachment_bytes: Option<usize>,
        log_level: Option<String>,
    ) -> PyResult<Bound<'_, PyAny>> {
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let mut builder = MailEngine::builder();
            if let Some(timeout) = timeout_seconds {
                builder = builder.timeout(seconds(timeout)?);
            }
            if let Some(bytes) = max_attachment_bytes {
                builder = builder.max_attachment_bytes(bytes);
            }
            if let Some(level) = log_level {
                builder = builder.log_level(level);
            }
            let inner = builder.build().await.map_err(py_error)?;
            Ok(Self { inner })
        })
    }

    fn discover<'py>(
        &self,
        py: Python<'py>,
        email_or_domain: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let engine = self.inner.clone();
        future_json(py, async move { engine.discover(email_or_domain).await })
    }

    fn connect_imap<'py>(
        &self,
        py: Python<'py>,
        account: PyRef<'_, PyAccountConfig>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let engine = self.inner.clone();
        let account = account.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let session = engine.connect_imap(account).await.map_err(py_error)?;
            Ok(PyImapSession::new(session))
        })
    }

    fn check_smtp_connection<'py>(
        &self,
        py: Python<'py>,
        account: PyRef<'_, PyAccountConfig>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let account = account.inner.clone();
        future_json(py, async move {
            let request = encode_request(&account)?;
            rusted_mail::session::check_smtp_connection(request).await
        })
    }

    fn connect_jmap<'py>(
        &self,
        py: Python<'py>,
        account: PyRef<'_, PyJmapAccountConfig>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let engine = self.inner.clone();
        let account = account.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let session = engine.connect_jmap(account).await.map_err(py_error)?;
            Ok(PyJmapSession::new(session))
        })
    }

    fn connect_pop3<'py>(
        &self,
        py: Python<'py>,
        account: PyRef<'_, PyPop3AccountConfig>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let engine = self.inner.clone();
        let account = account.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let session = engine.connect_pop3(account).await.map_err(py_error)?;
            Ok(PyPop3Session::new(session))
        })
    }
}

type ImapState = Arc<RwLock<Option<ImapSession>>>;

#[pyclass(name = "ImapSession", skip_from_py_object)]
#[derive(Clone)]
struct PyImapSession {
    id: i64,
    state: ImapState,
}

impl PyImapSession {
    fn new(session: ImapSession) -> Self {
        Self {
            id: session.id(),
            state: Arc::new(RwLock::new(Some(session))),
        }
    }
}

async fn with_imap<T, F>(state: ImapState, operation: F) -> Result<T, Error>
where
    F: for<'a> FnOnce(&'a ImapSession) -> futures_util::future::BoxFuture<'a, Result<T, Error>>,
{
    let guard = state.read().await;
    let session = guard.as_ref().ok_or(Error::NotFound)?;
    operation(session).await
}

#[pymethods]
impl PyImapSession {
    #[getter]
    fn id(&self) -> i64 {
        self.id
    }

    fn list_mailboxes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, |session| Box::pin(session.list_mailboxes())),
        )
    }

    fn list_subscribed_mailboxes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, |session| {
                Box::pin(session.list_subscribed_mailboxes())
            }),
        )
    }

    fn special_folders<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, |session| Box::pin(session.special_folders())),
        )
    }

    #[pyo3(signature = (refresh=false))]
    fn capabilities<'py>(&self, py: Python<'py>, refresh: bool) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.capabilities(refresh))
            }),
        )
    }

    fn mailbox_stats<'py>(&self, py: Python<'py>, mailbox: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.mailbox_stats(mailbox))
            }),
        )
    }

    #[pyo3(signature = (mailbox, read_only=false))]
    fn select_mailbox<'py>(
        &self,
        py: Python<'py>,
        mailbox: String,
        read_only: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.select_mailbox(mailbox, read_only))
            }),
        )
    }

    fn fetch<'py>(
        &self,
        py: Python<'py>,
        options: PyRef<'_, PyFetchOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let options = options.0.clone();
        future_json(
            py,
            with_imap(state, move |session| Box::pin(session.fetch(options))),
        )
    }

    fn fetch_body<'py>(
        &self,
        py: Python<'py>,
        uid: u32,
        options: PyRef<'_, PyBodyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let options = options.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.fetch_body(uid, options))
            }),
        )
    }

    fn fetch_body_json<'py>(
        &self,
        py: Python<'py>,
        uid: u32,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move {
                    rusted_mail::session::fetch_message_body(id, uid, request_json).await
                })
            }),
        )
    }

    fn fetch_attachment<'py>(
        &self,
        py: Python<'py>,
        uid: u32,
        index: usize,
        options: PyRef<'_, PyBodyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let options = options.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.fetch_attachment(uid, index, options))
            }),
        )
    }

    fn fetch_attachment_json<'py>(
        &self,
        py: Python<'py>,
        uid: u32,
        index: usize,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move {
                    rusted_mail::session::fetch_attachment(id, uid, index, request_json).await
                })
            }),
        )
    }

    fn search<'py>(
        &self,
        py: Python<'py>,
        options: PyRef<'_, PySearchOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let options = options.0.clone();
        future_json(
            py,
            with_imap(state, move |session| Box::pin(session.search(options))),
        )
    }

    fn search_json<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(
                    async move { rusted_mail::session::search_messages(id, request_json).await },
                )
            }),
        )
    }

    fn mark_read<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
        read: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.mark_read(&messages, read).await })
            }),
        )
    }

    fn set_flag<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
        flag: String,
        enabled: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.set_flag(&messages, flag, enabled).await })
            }),
        )
    }

    fn move_messages<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
        target_mailbox: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.move_messages(&messages, target_mailbox).await })
            }),
        )
    }

    fn copy_messages<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
        target_mailbox: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.copy_messages(&messages, target_mailbox).await })
            }),
        )
    }

    fn archive<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.archive(&messages).await })
            }),
        )
    }

    fn mark_spam<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.mark_spam(&messages).await })
            }),
        )
    }

    fn move_to_trash<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.move_to_trash(&messages).await })
            }),
        )
    }

    #[pyo3(signature = (messages, expunge=false))]
    fn delete_messages<'py>(
        &self,
        py: Python<'py>,
        messages: PyRef<'_, PyMessageSet>,
        expunge: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let messages = messages.0.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(async move { session.delete_messages(&messages, expunge).await })
            }),
        )
    }

    fn send<'py>(
        &self,
        py: Python<'py>,
        message: PyRef<'_, PyMessage>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let message = message.0.clone();
        future_json(
            py,
            with_imap(state, move |session| Box::pin(session.send(message))),
        )
    }

    fn send_json<'py>(&self, py: Python<'py>, request_json: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move { rusted_mail::session::send_mail(id, request_json).await })
            }),
        )
    }

    fn send_and_save<'py>(
        &self,
        py: Python<'py>,
        message: PyRef<'_, PyMessage>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let message = message.0.clone();
        future_json::<SendAndSaveResult, _>(
            py,
            with_imap(state, move |session| {
                Box::pin(session.send_and_save(message))
            }),
        )
    }

    fn send_and_save_json<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move { rusted_mail::session::send_and_save(id, request_json).await })
            }),
        )
    }

    fn create_mailbox<'py>(&self, py: Python<'py>, mailbox: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.create_mailbox(mailbox))
            }),
        )
    }

    fn delete_mailbox<'py>(&self, py: Python<'py>, mailbox: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.delete_mailbox(mailbox))
            }),
        )
    }

    fn rename_mailbox<'py>(
        &self,
        py: Python<'py>,
        from: String,
        to: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.rename_mailbox(from, to))
            }),
        )
    }

    fn set_subscribed<'py>(
        &self,
        py: Python<'py>,
        mailbox: String,
        subscribed: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                Box::pin(session.set_subscribed(mailbox, subscribed))
            }),
        )
    }

    fn namespace<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, |session| {
                let id = session.id();
                Box::pin(async move { rusted_mail::session::namespace(id).await })
            }),
        )
    }

    fn mailbox_quota<'py>(&self, py: Python<'py>, mailbox: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move { rusted_mail::session::mailbox_quota(id, mailbox).await })
            }),
        )
    }

    fn sync_mailbox<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move { rusted_mail::session::sync_mailbox(id, request_json).await })
            }),
        )
    }

    fn fetch_attachment_chunk<'py>(
        &self,
        py: Python<'py>,
        uid: u32,
        index: usize,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move {
                    rusted_mail::session::fetch_attachment_chunk(id, uid, index, request_json).await
                })
            }),
        )
    }

    fn sorted_search<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move {
                    rusted_mail::session::sorted_search_messages(id, request_json).await
                })
            }),
        )
    }

    fn thread<'py>(&self, py: Python<'py>, request_json: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(
                    async move { rusted_mail::session::thread_messages(id, request_json).await },
                )
            }),
        )
    }

    fn wait_for_mailbox_changes<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move {
                    rusted_mail::session::wait_for_mailbox_changes(id, request_json).await
                })
            }),
        )
    }

    fn expunge<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_imap(state, |session| {
                let id = session.id();
                Box::pin(async move { rusted_mail::session::expunge_mailbox(id).await })
            }),
        )
    }

    fn send_variant<'py>(
        &self,
        py: Python<'py>,
        operation: &str,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let operation = operation.to_string();
        let state = self.state.clone();
        future_encoded(
            py,
            with_imap(state, move |session| {
                let id = session.id();
                Box::pin(async move {
                    match operation.as_str() {
                        "reply" => rusted_mail::session::send_reply(id, request_json)
                            .await
                            .and_then(|value| encode_request(&value)),
                        "forward" => rusted_mail::session::send_forward(id, request_json)
                            .await
                            .and_then(|value| encode_request(&value)),
                        "reply_and_save" => {
                            rusted_mail::session::send_reply_and_save(id, request_json)
                                .await
                                .and_then(|value| encode_request(&value))
                        }
                        "forward_and_save" => {
                            rusted_mail::session::send_forward_and_save(id, request_json)
                                .await
                                .and_then(|value| encode_request(&value))
                        }
                        "draft" => rusted_mail::session::save_draft(id, request_json)
                            .await
                            .and_then(|value| encode_request(&value)),
                        "reply_draft" => rusted_mail::session::save_reply_draft(id, request_json)
                            .await
                            .and_then(|value| encode_request(&value)),
                        "forward_draft" => {
                            rusted_mail::session::save_forward_draft(id, request_json)
                                .await
                                .and_then(|value| encode_request(&value))
                        }
                        _ => Err(Error::InvalidRequest(format!(
                            "unsupported send operation: {operation}"
                        ))),
                    }
                })
            }),
        )
    }

    fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, async move {
            let session = state.write().await.take();
            if let Some(session) = session {
                session.close().await?;
            }
            Ok(())
        })
    }
}

type Pop3State = Arc<RwLock<Option<Pop3Session>>>;

#[pyclass(name = "Pop3Session", skip_from_py_object)]
#[derive(Clone)]
struct PyPop3Session {
    state: Pop3State,
}

impl PyPop3Session {
    fn new(session: Pop3Session) -> Self {
        Self {
            state: Arc::new(RwLock::new(Some(session))),
        }
    }
}

async fn with_pop3<T, F>(state: Pop3State, operation: F) -> Result<T, Error>
where
    F: for<'a> FnOnce(&'a Pop3Session) -> futures_util::future::BoxFuture<'a, Result<T, Error>>,
{
    let guard = state.read().await;
    let session = guard.as_ref().ok_or(Error::NotFound)?;
    operation(session).await
}

#[pymethods]
impl PyPop3Session {
    fn capabilities<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_pop3(state, |session| Box::pin(session.capabilities())),
        )
    }

    fn status<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, with_pop3(state, |session| Box::pin(session.status())))
    }

    fn list<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, with_pop3(state, |session| Box::pin(session.list())))
    }

    fn retrieve<'py>(
        &self,
        py: Python<'py>,
        sequence_number: u32,
        options: PyRef<'_, PyBodyOptions>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let options = options.0.clone();
        future_json(
            py,
            with_pop3(state, move |session| {
                Box::pin(session.retrieve(sequence_number, options))
            }),
        )
    }

    fn retrieve_raw<'py>(
        &self,
        py: Python<'py>,
        sequence_number: u32,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_pop3(state, move |session| {
                Box::pin(session.retrieve_raw(sequence_number))
            }),
        )
    }

    fn delete<'py>(&self, py: Python<'py>, sequence_number: u32) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_pop3(state, move |session| {
                Box::pin(session.delete(sequence_number))
            }),
        )
    }

    fn reset<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, with_pop3(state, |session| Box::pin(session.reset())))
    }

    fn noop<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, with_pop3(state, |session| Box::pin(session.noop())))
    }

    fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, async move {
            let session = state.write().await.take();
            if let Some(session) = session {
                session.close().await?;
            }
            Ok(())
        })
    }
}

type JmapState = Arc<RwLock<Option<JmapSession>>>;

#[pyclass(name = "JmapSession", skip_from_py_object)]
#[derive(Clone)]
struct PyJmapSession {
    id: i64,
    default_account_id: String,
    state: JmapState,
}

impl PyJmapSession {
    fn new(session: JmapSession) -> Self {
        Self {
            id: session.id(),
            default_account_id: session.default_account_id().to_string(),
            state: Arc::new(RwLock::new(Some(session))),
        }
    }
}

async fn with_jmap<T, F>(state: JmapState, operation: F) -> Result<T, Error>
where
    F: for<'a> FnOnce(&'a JmapSession) -> futures_util::future::BoxFuture<'a, Result<T, Error>>,
{
    let guard = state.read().await;
    let session = guard.as_ref().ok_or(Error::NotFound)?;
    operation(session).await
}

#[pymethods]
impl PyJmapSession {
    #[getter]
    fn id(&self) -> i64 {
        self.id
    }

    #[getter]
    fn default_account_id(&self) -> &str {
        &self.default_account_id
    }

    fn session_info<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, |session| Box::pin(session.session_info())),
        )
    }

    fn refresh<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, with_jmap(state, |session| Box::pin(session.refresh())))
    }

    fn list_mailboxes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, |session| Box::pin(session.list_mailboxes())),
        )
    }

    fn list_mailboxes_query<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                let id = session.id();
                Box::pin(
                    async move { rusted_mail::jmap::jmap_list_mailboxes(id, request_json).await },
                )
            }),
        )
    }

    fn get_mailbox<'py>(&self, py: Python<'py>, id: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| Box::pin(session.get_mailbox(id))),
        )
    }

    #[pyo3(signature = (name, parent_id=None))]
    fn create_mailbox<'py>(
        &self,
        py: Python<'py>,
        name: String,
        parent_id: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                Box::pin(session.create_mailbox(name, parent_id))
            }),
        )
    }

    fn rename_mailbox<'py>(
        &self,
        py: Python<'py>,
        id: String,
        name: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                Box::pin(session.rename_mailbox(id, name))
            }),
        )
    }

    #[pyo3(signature = (id, delete_emails=false))]
    fn delete_mailbox<'py>(
        &self,
        py: Python<'py>,
        id: String,
        delete_emails: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                Box::pin(session.delete_mailbox(id, delete_emails))
            }),
        )
    }

    fn get_email<'py>(&self, py: Python<'py>, id: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| Box::pin(session.get_email(id))),
        )
    }

    fn import_email<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                let id = session.id();
                Box::pin(
                    async move { rusted_mail::jmap::jmap_import_email(id, request_json).await },
                )
            }),
        )
    }

    fn query_emails<'py>(
        &self,
        py: Python<'py>,
        query: PyRef<'_, PyJmapEmailQuery>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        let query = query.0.clone();
        future_json(
            py,
            with_jmap(state, move |session| Box::pin(session.query_emails(query))),
        )
    }

    fn query_emails_json<'py>(
        &self,
        py: Python<'py>,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                let id = session.id();
                Box::pin(
                    async move { rusted_mail::jmap::jmap_query_emails(id, request_json).await },
                )
            }),
        )
    }

    fn set_email_keyword<'py>(
        &self,
        py: Python<'py>,
        id: String,
        keyword: String,
        enabled: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                Box::pin(session.set_email_keyword(id, keyword, enabled))
            }),
        )
    }

    fn set_email_mailboxes<'py>(
        &self,
        py: Python<'py>,
        id: String,
        mailbox_ids: Vec<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                Box::pin(session.set_email_mailboxes(id, mailbox_ids))
            }),
        )
    }

    fn set_email_keywords<'py>(
        &self,
        py: Python<'py>,
        id: String,
        request_json: String,
    ) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| {
                let session_id = session.id();
                Box::pin(async move {
                    rusted_mail::jmap::jmap_set_email_keywords(session_id, id, request_json).await
                })
            }),
        )
    }

    fn destroy_email<'py>(&self, py: Python<'py>, id: String) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(
            py,
            with_jmap(state, move |session| Box::pin(session.destroy_email(id))),
        )
    }

    fn close<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let state = self.state.clone();
        future_json(py, async move {
            let session = state.write().await.take();
            if let Some(session) = session {
                session.close().await?;
            }
            Ok(())
        })
    }
}

#[pymodule]
fn _rusted_mail(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("NativeMailError", module.py().get_type::<NativeMailError>())?;
    module.add_class::<PyCredentials>()?;
    module.add_class::<PyServerConfig>()?;
    module.add_class::<PyPop3ServerConfig>()?;
    module.add_class::<PyAccountConfig>()?;
    module.add_class::<PyPop3AccountConfig>()?;
    module.add_class::<PyJmapAccountConfig>()?;
    module.add_class::<PyFetchOptions>()?;
    module.add_class::<PyBodyOptions>()?;
    module.add_class::<PySearchOptions>()?;
    module.add_class::<PyMessageSet>()?;
    module.add_class::<PyJmapEmailQuery>()?;
    module.add_class::<PyAttachment>()?;
    module.add_class::<PyMessage>()?;
    module.add_class::<PyMailEngine>()?;
    module.add_class::<PyImapSession>()?;
    module.add_class::<PyPop3Session>()?;
    module.add_class::<PyJmapSession>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_error_codes_match_python_contract() {
        assert_eq!(error_code(&ErrorCode::InvalidRequest), "INVALID_REQUEST");
        assert_eq!(error_code(&ErrorCode::UnsupportedAuth), "UNSUPPORTED_AUTH");
        assert_eq!(error_code(&ErrorCode::Cancelled), "CANCELLED");
    }

    #[test]
    fn timeout_validation_rejects_invalid_values() {
        Python::initialize();
        Python::attach(|_| {
            assert!(seconds(0.0).is_err());
            assert!(seconds(f64::NAN).is_err());
            assert!(seconds(1e20).is_err());
            assert_eq!(seconds(1.5).unwrap(), Duration::from_millis(1_500));
        });
    }
}
