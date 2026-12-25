use std::collections::HashMap;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::internal_jmap_client as jmap_client;
use base64::Engine as _;
use jmap_client::client::{Client, Credentials};
use jmap_client::core::query::{Filter as JmapFilter, QueryResponse};
use jmap_client::email::{self, Email, EmailAddress, EmailBodyPart, Property};
use jmap_client::mailbox::{self, Mailbox, Role};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tracing::info;

use crate::dns_config::reqwest_client_builder_customizer_with_config;
use crate::error::MailJniError;
use crate::models::{
    Credential, JmapAccountInfo, JmapConfig, JmapEmail, JmapEmailAddress, JmapEmailBodyPart,
    JmapEmailImportRequest, JmapEmailQueryOptions, JmapEmailQueryRequest,
    JmapEmailSetKeywordsRequest, JmapEmailSetMailboxesRequest, JmapEmailSort, JmapMailbox,
    JmapMailboxCreateRequest, JmapMailboxQueryRequest, JmapMailboxRights, JmapOpenSessionResponse,
    JmapQueryResult, JmapSessionInfo, RuntimeConfig,
};
use crate::network_security::validate_runtime_host_target;
use crate::runtime::next_random_positive_id;

static JMAP_SESSIONS: std::sync::LazyLock<RwLock<HashMap<i64, Arc<Mutex<Client>>>>> =
    std::sync::LazyLock::new(|| RwLock::new(HashMap::new()));
static NEXT_JMAP_SESSION_ID: AtomicI64 = AtomicI64::new(1);

pub async fn jmap_open_session(
    config_json: String,
) -> Result<JmapOpenSessionResponse, MailJniError> {
    let config: JmapConfig = serde_json::from_str(&config_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_jmap_config(&config)?;
    let session_url = parse_jmap_https_url(&config.url)?;
    validate_jmap_runtime_policy(&config, &session_url).await?;

    let runtime_config = crate::session::runtime_config().lock().await.clone();
    let jmap_http_customizer = reqwest_client_builder_customizer_with_config(&runtime_config)?;

    let mut builder = Client::new()
        .timeout(Duration::from_millis(config.timeout_ms))
        .accept_invalid_certs(config.accept_invalid_certs)
        .follow_redirects(config.trusted_hosts.clone())
        .http_client_builder_customizer(move |builder| jmap_http_customizer(builder));
    builder = match config.credential {
        Credential::Password { secret } => {
            let username = config.username.ok_or_else(|| {
                MailJniError::InvalidRequest(
                    "username is required for JMAP password auth".to_string(),
                )
            })?;
            builder.credentials(Credentials::basic(&username, &secret))
        }
        Credential::OAuth { access_token } => {
            builder.credentials(Credentials::bearer(access_token))
        }
    };

    info!(url = %session_url, "opening JMAP session");
    let mut client = builder
        .connect(session_url.as_str())
        .await
        .map_err(map_jmap_error)?;
    validate_jmap_endpoint_hosts(client.endpoint_hosts(), &runtime_config).await?;
    if let Some(default_account_id) = config.default_account_id {
        client.set_default_account_id(default_account_id);
    } else if client.default_account_id().is_empty() {
        return Err(MailJniError::Server(
            "server did not advertise a default mail account; set defaultAccountId".to_string(),
        ));
    }
    let default_account_id = client.default_account_id().to_string();
    let session_id = next_random_positive_id(&NEXT_JMAP_SESSION_ID, |id| {
        JMAP_SESSIONS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&id)
    });
    JMAP_SESSIONS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(session_id, Arc::new(Mutex::new(client)));
    info!(session_id, "JMAP session opened");
    Ok(JmapOpenSessionResponse {
        session_id,
        default_account_id,
    })
}

#[allow(clippy::unused_async)] // All session entry points intentionally share an async API.
pub async fn jmap_close_session(session_id: i64) -> Result<Value, MailJniError> {
    JMAP_SESSIONS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&session_id)
        .ok_or(MailJniError::NotFound)?;
    info!(session_id, "JMAP session closed");
    Ok(json!({}))
}

/// Removes a JMAP session when its typed owner is dropped.
#[doc(hidden)]
pub fn discard_jmap_session(session_id: i64) {
    JMAP_SESSIONS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&session_id);
}

pub async fn jmap_session_info(session_id: i64) -> Result<JmapSessionInfo, MailJniError> {
    with_jmap_session(session_id, |session| async move {
        let client = session.lock().await;
        let session = client.session();
        let accounts = session
            .accounts()
            .filter_map(|id| {
                session.account(id).map(|account| JmapAccountInfo {
                    id: id.clone(),
                    name: account.name().to_string(),
                    is_personal: account.is_personal(),
                    is_read_only: account.is_read_only(),
                    capabilities: account.capabilities().map(ToOwned::to_owned).collect(),
                })
            })
            .collect();
        Ok(JmapSessionInfo {
            session_id,
            username: session.username().to_string(),
            session_url: client.session_url().to_string(),
            default_account_id: client.default_account_id().to_string(),
            state: session.state().to_string(),
            api_url: session.api_url().to_string(),
            download_url: session.download_url().to_string(),
            upload_url: session.upload_url().to_string(),
            event_source_url: session.event_source_url().to_string(),
            capabilities: session.capabilities().map(ToOwned::to_owned).collect(),
            accounts,
        })
    })
    .await
}

pub async fn jmap_refresh_session(session_id: i64) -> Result<JmapSessionInfo, MailJniError> {
    with_jmap_session(session_id, |session| async move {
        let runtime = crate::dns_config::current_runtime_config().await;
        let mut client = session.lock().await;
        let fetched = client.fetch_session().await.map_err(map_jmap_error)?;
        validate_jmap_endpoint_hosts(fetched.hosts(), &runtime).await?;
        client.install_session(fetched);
        drop(client);
        jmap_session_info(session_id).await
    })
    .await
}

pub async fn jmap_list_mailboxes(
    session_id: i64,
    request_json: String,
) -> Result<Vec<JmapMailbox>, MailJniError> {
    let request: JmapMailboxQueryRequest = empty_object_if_blank(&request_json)?;
    with_jmap_session(session_id, |session| async move {
        let client = session.lock().await;
        let filter = jmap_mailbox_filter(&request)?;
        let sort = if request.sort_by_name {
            Some(vec![mailbox::query::Comparator::name()])
        } else {
            None
        };
        let ids = client
            .mailbox_query_all(filter, sort)
            .await
            .map_err(map_jmap_error)?;
        let mailboxes = client
            .mailbox_get_many(&ids)
            .await
            .map_err(map_jmap_error)?;
        Ok(mailboxes.iter().map(mailbox_to_model).collect())
    })
    .await
}

pub async fn jmap_get_mailbox(
    session_id: i64,
    mailbox_id: String,
) -> Result<JmapMailbox, MailJniError> {
    validate_non_empty("mailboxId", &mailbox_id)?;
    with_jmap_session(session_id, |session| async move {
        let mailbox = session
            .lock()
            .await
            .mailbox_get(&mailbox_id, None::<Vec<mailbox::Property>>)
            .await
            .map_err(map_jmap_error)?
            .ok_or(MailJniError::NotFound)?;
        Ok(mailbox_to_model(&mailbox))
    })
    .await
}

pub async fn jmap_create_mailbox(
    session_id: i64,
    request_json: String,
) -> Result<JmapMailbox, MailJniError> {
    let request: JmapMailboxCreateRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_non_empty("name", &request.name)?;
    with_jmap_session(session_id, |session| async move {
        let role = role_from_optional(request.role.as_deref())?;
        let mailbox = session
            .lock()
            .await
            .mailbox_create(
                request.name.clone(),
                request.parent_id.clone(),
                role.clone(),
            )
            .await
            .map_err(map_jmap_error)?;
        Ok(created_mailbox_to_model(&mailbox, request, role))
    })
    .await
}

pub async fn jmap_rename_mailbox(
    session_id: i64,
    mailbox_id: String,
    name: String,
) -> Result<Option<JmapMailbox>, MailJniError> {
    validate_non_empty("mailboxId", &mailbox_id)?;
    validate_non_empty("name", &name)?;
    with_jmap_session(session_id, |session| async move {
        let updated = session
            .lock()
            .await
            .mailbox_rename(&mailbox_id, name.clone())
            .await
            .map_err(map_jmap_error)?;
        Ok(updated.as_ref().map(|mailbox| {
            let mut model = mailbox_to_model(mailbox);
            fill_if_empty(&mut model.id, mailbox_id);
            model.name.get_or_insert(name);
            model
        }))
    })
    .await
}

pub async fn jmap_delete_mailbox(
    session_id: i64,
    mailbox_id: String,
    delete_emails: bool,
) -> Result<Value, MailJniError> {
    validate_non_empty("mailboxId", &mailbox_id)?;
    with_jmap_session(session_id, |session| async move {
        session
            .lock()
            .await
            .mailbox_destroy(&mailbox_id, delete_emails)
            .await
            .map_err(map_jmap_error)?;
        Ok(json!({}))
    })
    .await
}

pub async fn jmap_query_emails(
    session_id: i64,
    request_json: String,
) -> Result<JmapQueryResult, MailJniError> {
    let request: JmapEmailQueryRequest = empty_object_if_blank(&request_json)?;
    let options: JmapEmailQueryOptions = empty_object_if_blank(&request_json)?;
    with_jmap_session(session_id, |session| async move {
        let client = session.lock().await;
        let result = jmap_email_query(&client, &request, &options)
            .send_query_email()
            .await
            .map_err(map_jmap_error)?;
        Ok(query_to_model(&result))
    })
    .await
}

pub async fn jmap_get_email(session_id: i64, email_id: String) -> Result<JmapEmail, MailJniError> {
    validate_non_empty("emailId", &email_id)?;
    with_jmap_session(session_id, |session| async move {
        let email = session
            .lock()
            .await
            .email_get(&email_id, Some(default_email_properties()))
            .await
            .map_err(map_jmap_error)?
            .ok_or(MailJniError::NotFound)?;
        Ok(email_to_model(&email))
    })
    .await
}

pub async fn jmap_import_email(
    session_id: i64,
    request_json: String,
) -> Result<JmapEmail, MailJniError> {
    let request: JmapEmailImportRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    if request.mailbox_ids.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "mailboxIds must not be empty".to_string(),
        ));
    }
    let runtime = crate::dns_config::current_runtime_config().await;
    ensure_jmap_import_size(&request.raw_base64, &runtime)?;
    let raw = base64::prelude::BASE64_STANDARD
        .decode(request.raw_base64)
        .map_err(|e| MailJniError::InvalidRequest(format!("rawBase64 is invalid: {e}")))?;
    with_jmap_session(session_id, |session| async move {
        let keywords = if request.keywords.is_empty() {
            None
        } else {
            Some(request.keywords)
        };
        let email = session
            .lock()
            .await
            .email_import(
                raw,
                request.mailbox_ids.clone(),
                keywords.clone(),
                request.received_at,
            )
            .await
            .map_err(map_jmap_error)?;
        let mut model = email_to_model(&email);
        fill_if_empty(&mut model.mailbox_ids, request.mailbox_ids);
        fill_if_empty(&mut model.keywords, keywords.unwrap_or_default());
        model.received_at = model.received_at.or(request.received_at);
        Ok(model)
    })
    .await
}

pub async fn jmap_set_email_keyword(
    session_id: i64,
    email_id: String,
    keyword: String,
    enabled: bool,
) -> Result<Option<JmapEmail>, MailJniError> {
    validate_non_empty("emailId", &email_id)?;
    validate_non_empty("keyword", &keyword)?;
    with_jmap_session(session_id, |session| async move {
        let updated = session
            .lock()
            .await
            .email_set_keyword(&email_id, &keyword, enabled)
            .await
            .map_err(map_jmap_error)?;
        Ok(updated.as_ref().map(|email| {
            let mut model = email_to_model(email);
            fill_if_empty(&mut model.id, email_id);
            model
        }))
    })
    .await
}

pub async fn jmap_set_email_keywords(
    session_id: i64,
    email_id: String,
    request_json: String,
) -> Result<Option<JmapEmail>, MailJniError> {
    let request: JmapEmailSetKeywordsRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    validate_non_empty("emailId", &email_id)?;
    with_jmap_session(session_id, |session| async move {
        let updated = session
            .lock()
            .await
            .email_set_keywords(&email_id, request.keywords.clone())
            .await
            .map_err(map_jmap_error)?;
        Ok(updated.as_ref().map(|email| {
            let mut model = email_to_model(email);
            fill_if_empty(&mut model.id, email_id);
            fill_if_empty(&mut model.keywords, request.keywords);
            model
        }))
    })
    .await
}

pub async fn jmap_set_email_mailboxes(
    session_id: i64,
    email_id: String,
    request_json: String,
) -> Result<Option<JmapEmail>, MailJniError> {
    let request: JmapEmailSetMailboxesRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    if request.mailbox_ids.is_empty() {
        return Err(MailJniError::InvalidRequest(
            "mailboxIds must not be empty".to_string(),
        ));
    }
    validate_non_empty("emailId", &email_id)?;
    with_jmap_session(session_id, |session| async move {
        let updated = session
            .lock()
            .await
            .email_set_mailboxes(&email_id, request.mailbox_ids.clone())
            .await
            .map_err(map_jmap_error)?;
        Ok(updated.as_ref().map(|email| {
            let mut model = email_to_model(email);
            fill_if_empty(&mut model.id, email_id);
            fill_if_empty(&mut model.mailbox_ids, request.mailbox_ids);
            model
        }))
    })
    .await
}

pub async fn jmap_destroy_email(session_id: i64, email_id: String) -> Result<Value, MailJniError> {
    validate_non_empty("emailId", &email_id)?;
    with_jmap_session(session_id, |session| async move {
        session
            .lock()
            .await
            .email_destroy(&email_id)
            .await
            .map_err(map_jmap_error)?;
        Ok(json!({}))
    })
    .await
}

async fn with_jmap_session<T, F, Fut>(session_id: i64, f: F) -> Result<T, MailJniError>
where
    F: FnOnce(Arc<Mutex<Client>>) -> Fut,
    Fut: std::future::Future<Output = Result<T, MailJniError>>,
{
    let session = JMAP_SESSIONS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&session_id)
        .cloned()
        .ok_or(MailJniError::NotFound)?;
    f(session).await
}

fn validate_jmap_config(config: &JmapConfig) -> Result<(), MailJniError> {
    validate_non_empty("url", &config.url)?;
    parse_jmap_https_url(&config.url)?;
    match &config.credential {
        Credential::Password { secret } => {
            validate_non_empty("password", secret)?;
            let username = config.username.as_deref().ok_or_else(|| {
                MailJniError::InvalidRequest(
                    "username is required for JMAP password auth".to_string(),
                )
            })?;
            validate_non_empty("username", username)?;
        }
        Credential::OAuth { access_token } => {
            validate_non_empty("accessToken", access_token)?;
            if reqwest::header::HeaderValue::from_str(access_token).is_err() {
                return Err(MailJniError::InvalidRequest(
                    "accessToken must not contain control or non-ASCII characters".to_string(),
                ));
            }
        }
    }
    if config.timeout_ms == 0 {
        return Err(MailJniError::InvalidRequest(
            "timeoutMs must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

fn parse_jmap_https_url(value: &str) -> Result<url::Url, MailJniError> {
    let url = url::Url::parse(value.trim())
        .map_err(|error| MailJniError::InvalidRequest(format!("url is invalid: {error}")))?;
    if url.scheme() != "https" {
        return Err(MailJniError::InvalidRequest(
            "url must use https".to_string(),
        ));
    }
    if url.host_str().is_none() {
        return Err(MailJniError::InvalidRequest(
            "url must include a host".to_string(),
        ));
    }
    Ok(url)
}

async fn validate_jmap_runtime_policy(
    config: &JmapConfig,
    session_url: &url::Url,
) -> Result<(), MailJniError> {
    let runtime = crate::dns_config::current_runtime_config().await;
    if config.accept_invalid_certs && !runtime.security.allow_invalid_certificates_for_testing {
        return Err(MailJniError::InvalidRequest(
            "acceptInvalidCerts requires runtime security.allowInvalidCertificatesForTesting"
                .to_string(),
        ));
    }
    let host = session_url
        .host_str()
        .ok_or_else(|| MailJniError::InvalidRequest("url must include a host".to_string()))?;
    validate_runtime_host_target(host, "url host", &runtime).await?;
    for trusted_host in &config.trusted_hosts {
        validate_runtime_host_target(trusted_host, "trustedHosts", &runtime).await?;
    }
    Ok(())
}

/// Applies the runtime network policy to hosts named by the session resource.
///
/// The DNS resolver enforces the policy for host names only, so IP literals
/// would otherwise go unchecked.
async fn validate_jmap_endpoint_hosts(
    hosts: &[String],
    runtime: &RuntimeConfig,
) -> Result<(), MailJniError> {
    for host in hosts {
        validate_runtime_host_target(host, "JMAP session endpoint host", runtime).await?;
    }
    Ok(())
}

fn ensure_jmap_import_size(raw_base64: &str, config: &RuntimeConfig) -> Result<(), MailJniError> {
    let Some(max_message_bytes) = config.effective_max_message_bytes() else {
        return Ok(());
    };
    let decoded_len = decoded_base64_len(raw_base64)?;
    if decoded_len > max_message_bytes {
        return Err(MailJniError::InvalidRequest(format!(
            "rawBase64 decoded size {decoded_len} exceeds maxMessageBytes {max_message_bytes}"
        )));
    }
    Ok(())
}

fn decoded_base64_len(value: &str) -> Result<usize, MailJniError> {
    let len = value.len();
    if !len.is_multiple_of(4) {
        return Err(MailJniError::InvalidRequest(
            "rawBase64 length must be a multiple of 4".to_string(),
        ));
    }
    let padding = value
        .as_bytes()
        .iter()
        .rev()
        .take_while(|byte| **byte == b'=')
        .count()
        .min(2);
    Ok((len / 4) * 3 - padding)
}

#[allow(clippy::needless_pass_by_value)] // Used directly as a Result::map_err callback.
fn map_jmap_error(error: jmap_client::Error) -> MailJniError {
    let message = error.to_string();
    // Callers refresh OAuth tokens on `Auth`, so an HTTP 401 must be distinct.
    let unauthorized = match &error {
        jmap_client::Error::Problem(problem) => problem.status == Some(401),
        jmap_client::Error::Server(status) => status.starts_with("401 "),
        _ => false,
    };
    if unauthorized {
        return MailJniError::Auth(message);
    }
    match error {
        jmap_client::Error::Transport(_) => MailJniError::Network(message),
        jmap_client::Error::Parse(_) | jmap_client::Error::Internal(_) => {
            MailJniError::Internal(message)
        }
        jmap_client::Error::Problem(_) | jmap_client::Error::Server(_) => {
            MailJniError::Server(message)
        }
        jmap_client::Error::Method(_) | jmap_client::Error::Set(_) => MailJniError::Server(message),
    }
}

fn empty_object_if_blank<T>(json: &str) -> Result<T, MailJniError>
where
    T: serde::de::DeserializeOwned,
{
    serde_json::from_str(if json.trim().is_empty() { "{}" } else { json })
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))
}

fn validate_non_empty(name: &str, value: &str) -> Result<(), MailJniError> {
    if value.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(format!(
            "{name} must not be empty"
        )));
    }
    Ok(())
}

fn jmap_mailbox_filter(
    request: &JmapMailboxQueryRequest,
) -> Result<Option<JmapFilter<mailbox::query::Filter>>, MailJniError> {
    let mut filters = Vec::new();
    if let Some(role) = request
        .role
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        filters.push(mailbox::query::Filter::role(role_from_str(role)?));
    }
    if let Some(name) = request
        .name
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        filters.push(mailbox::query::Filter::name(name));
    }
    if let Some(parent_id) = request.parent_id.as_ref() {
        filters.push(mailbox::query::Filter::parent_id(Some(parent_id)));
    }
    if let Some(is_subscribed) = request.is_subscribed {
        filters.push(mailbox::query::Filter::is_subscribed(is_subscribed));
    }
    Ok(and_filter(filters))
}

fn jmap_email_filter(request: &JmapEmailQueryRequest) -> Option<JmapFilter<email::query::Filter>> {
    let mut filters = Vec::new();
    if let Some(value) = non_empty(request.in_mailbox.as_deref()) {
        filters.push(email::query::Filter::in_mailbox(value));
    }
    if let Some(value) = non_empty(request.text.as_deref()) {
        filters.push(email::query::Filter::text(value));
    }
    if let Some(value) = non_empty(request.from.as_deref()) {
        filters.push(email::query::Filter::from(value));
    }
    if let Some(value) = non_empty(request.to.as_deref()) {
        filters.push(email::query::Filter::to(value));
    }
    if let Some(value) = non_empty(request.subject.as_deref()) {
        filters.push(email::query::Filter::subject(value));
    }
    if let Some(value) = non_empty(request.body.as_deref()) {
        filters.push(email::query::Filter::body(value));
    }
    if let Some(value) = non_empty(request.has_keyword.as_deref()) {
        filters.push(email::query::Filter::has_keyword(value));
    }
    if let Some(value) = non_empty(request.not_keyword.as_deref()) {
        filters.push(email::query::Filter::not_keyword(value));
    }
    if let Some(value) = request.has_attachment {
        filters.push(email::query::Filter::has_attachment(value));
    }
    if let Some(value) = request.after {
        filters.push(email::query::Filter::after(value));
    }
    if let Some(value) = request.before {
        filters.push(email::query::Filter::before(value));
    }
    if let Some(value) = request.min_size {
        filters.push(email::query::Filter::min_size(value));
    }
    if let Some(value) = request.max_size {
        filters.push(email::query::Filter::max_size(value));
    }
    and_filter(filters)
}

fn jmap_email_query<'a>(
    client: &'a Client,
    request: &JmapEmailQueryRequest,
    options: &JmapEmailQueryOptions,
) -> jmap_client::core::request::Request<'a> {
    let mut call = client.build();
    let query = call.query_email();
    if let Some(filter) = jmap_email_filter(request) {
        query.filter(filter);
    }
    if let Some(sort) = jmap_email_sort(request, options.descending) {
        query.sort(sort);
    }
    if let Some(position) = options.position {
        query.position(position);
    }
    if let Some(limit) = options.limit {
        query.limit(limit);
    }
    if options.calculate_total {
        query.calculate_total(true);
    }
    call
}

fn jmap_email_sort(
    request: &JmapEmailQueryRequest,
    descending: bool,
) -> Option<Vec<jmap_client::core::query::Comparator<email::query::Comparator>>> {
    if request.sort.is_empty() {
        return None;
    }
    Some(
        request
            .sort
            .iter()
            .map(|sort| match sort {
                JmapEmailSort::ReceivedAt => email::query::Comparator::received_at(),
                JmapEmailSort::SentAt => email::query::Comparator::sent_at(),
                JmapEmailSort::From => email::query::Comparator::from(),
                JmapEmailSort::To => email::query::Comparator::to(),
                JmapEmailSort::Subject => email::query::Comparator::subject(),
                JmapEmailSort::Size => email::query::Comparator::size(),
            })
            .map(|comparator| comparator.is_ascending(!descending))
            .collect(),
    )
}

fn and_filter<T>(filters: Vec<T>) -> Option<JmapFilter<T>>
where
    T: serde::Serialize + Clone,
{
    match filters.len() {
        0 => None,
        1 => filters.into_iter().next().map(JmapFilter::from),
        _ => Some(JmapFilter::and(filters)),
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn role_from_optional(role: Option<&str>) -> Result<Role, MailJniError> {
    role.map_or(Ok(Role::None), role_from_str)
}

fn role_from_str(role: &str) -> Result<Role, MailJniError> {
    Ok(match role.trim().to_ascii_uppercase().as_str() {
        "" | "NONE" => Role::None,
        "ARCHIVE" => Role::Archive,
        "DRAFTS" => Role::Drafts,
        "IMPORTANT" => Role::Important,
        "INBOX" => Role::Inbox,
        "JUNK" => Role::Junk,
        "SENT" => Role::Sent,
        "TRASH" => Role::Trash,
        other
            if other
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') =>
        {
            Role::Other(other.to_ascii_lowercase())
        }
        _ => {
            return Err(MailJniError::InvalidRequest(
                "role must be a known JMAP mailbox role or atom".to_string(),
            ));
        }
    })
}

fn role_to_string(role: Role) -> Option<String> {
    match role {
        Role::None => None,
        Role::Archive => Some("ARCHIVE".to_string()),
        Role::Drafts => Some("DRAFTS".to_string()),
        Role::Important => Some("IMPORTANT".to_string()),
        Role::Inbox => Some("INBOX".to_string()),
        Role::Junk => Some("JUNK".to_string()),
        Role::Sent => Some("SENT".to_string()),
        Role::Trash => Some("TRASH".to_string()),
        Role::Other(value) => Some(value),
    }
}

fn mailbox_to_model(mailbox: &Mailbox) -> JmapMailbox {
    JmapMailbox {
        id: mailbox.id().unwrap_or_default().to_string(),
        name: mailbox.name().map(ToOwned::to_owned),
        parent_id: mailbox.parent_id().map(ToOwned::to_owned),
        role: role_to_string(mailbox.role()),
        sort_order: mailbox.sort_order(),
        total_emails: mailbox.total_emails(),
        unread_emails: mailbox.unread_emails(),
        total_threads: mailbox.total_threads(),
        unread_threads: mailbox.unread_threads(),
        is_subscribed: mailbox.is_subscribed(),
        rights: mailbox.my_rights().map(|rights| JmapMailboxRights {
            may_read_items: rights.may_read_items(),
            may_add_items: rights.may_add_items(),
            may_remove_items: rights.may_remove_items(),
            may_set_seen: rights.may_set_seen(),
            may_set_keywords: rights.may_set_keywords(),
            may_create_child: rights.may_create_child(),
            may_rename: rights.may_rename(),
            may_delete: rights.may_delete(),
            may_submit: rights.may_submit(),
        }),
    }
}

/// Completes a created mailbox with the properties the client sent, which the
/// server does not echo (RFC 8620 section 5.3).
fn created_mailbox_to_model(
    mailbox: &Mailbox,
    request: JmapMailboxCreateRequest,
    role: Role,
) -> JmapMailbox {
    let mut model = mailbox_to_model(mailbox);
    model.name.get_or_insert(request.name);
    model.parent_id = model.parent_id.or(request.parent_id);
    model.role = model.role.or_else(|| role_to_string(role));
    model
}

/// Sets `target` when the server left it out of a partial object.
fn fill_if_empty<T: Default + PartialEq>(target: &mut T, value: T) {
    if *target == T::default() {
        *target = value;
    }
}

fn query_to_model(query: &QueryResponse) -> JmapQueryResult {
    JmapQueryResult {
        account_id: query.account_id().to_string(),
        query_state: query.query_state().to_string(),
        can_calculate_changes: query.can_calculate_changes(),
        position: query.position(),
        total: query.total(),
        limit: query.limit(),
        ids: query.ids().to_vec(),
    }
}

fn default_email_properties() -> Vec<Property> {
    vec![
        Property::Id,
        Property::BlobId,
        Property::ThreadId,
        Property::MailboxIds,
        Property::Keywords,
        Property::Size,
        Property::ReceivedAt,
        Property::MessageId,
        Property::InReplyTo,
        Property::References,
        Property::From,
        Property::To,
        Property::Cc,
        Property::Bcc,
        Property::ReplyTo,
        Property::Subject,
        Property::SentAt,
        Property::TextBody,
        Property::HtmlBody,
        Property::Attachments,
        Property::HasAttachment,
        Property::Preview,
    ]
}

fn email_to_model(email: &Email) -> JmapEmail {
    JmapEmail {
        id: email.id().unwrap_or_default().to_string(),
        blob_id: email.blob_id().map(ToOwned::to_owned),
        thread_id: email.thread_id().map(ToOwned::to_owned),
        mailbox_ids: email
            .mailbox_ids()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        keywords: email
            .keywords()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        size: email.size(),
        received_at: email.received_at(),
        sent_at: email.sent_at(),
        message_id: email.message_id().unwrap_or_default().to_vec(),
        in_reply_to: email.in_reply_to().unwrap_or_default().to_vec(),
        references: email.references().unwrap_or_default().to_vec(),
        from: addresses_to_model(email.from()),
        to: addresses_to_model(email.to()),
        cc: addresses_to_model(email.cc()),
        bcc: addresses_to_model(email.bcc()),
        reply_to: addresses_to_model(email.reply_to()),
        subject: email.subject().map(ToOwned::to_owned),
        preview: email.preview().map(ToOwned::to_owned),
        has_attachment: email.has_attachment(),
        text_body: body_parts_to_model(email.text_body()),
        html_body: body_parts_to_model(email.html_body()),
        attachments: body_parts_to_model(email.attachments()),
    }
}

fn addresses_to_model(addresses: Option<&[EmailAddress]>) -> Vec<JmapEmailAddress> {
    addresses
        .unwrap_or_default()
        .iter()
        .map(|address| JmapEmailAddress {
            name: address.name().map(ToOwned::to_owned),
            email: address.email().to_string(),
        })
        .collect()
}

fn body_parts_to_model(parts: Option<&[EmailBodyPart]>) -> Vec<JmapEmailBodyPart> {
    parts
        .unwrap_or_default()
        .iter()
        .map(|part| JmapEmailBodyPart {
            part_id: part.part_id().map(ToOwned::to_owned),
            blob_id: part.blob_id().map(ToOwned::to_owned),
            size: part.size(),
            name: part.name().map(ToOwned::to_owned),
            content_type: part.content_type().map(ToOwned::to_owned),
            charset: part.charset().map(ToOwned::to_owned),
            disposition: part.content_disposition().map(ToOwned::to_owned),
            content_id: part.content_id().map(ToOwned::to_owned),
        })
        .collect()
}

#[cfg(test)]
mod tests;
