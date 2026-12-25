/*
 * Copyright Stalwart Labs LLC See the COPYING
 * file at the top-level directory of this distribution.
 *
 * Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
 * https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
 * <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
 * option. This file may not be copied, modified, or distributed
 * except according to those terms.
 */

use crate::internal_jmap_client::{
    Error, URI, blob,
    core::{
        request::{self, Request},
        response,
        session::{Session, URLPart},
    },
};
use base64::{Engine, engine::general_purpose};
#[cfg(any())]
use reqwest::blocking::{Client as HttpClient, Response};
use reqwest::{Client as HttpClient, Response};
use reqwest::{
    Url,
    header::{self},
    redirect,
};
use serde::de::DeserializeOwned;
use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const DEFAULT_TIMEOUT_MS: u64 = 10 * 1000;
const MAX_REDIRECTS: usize = 5;
// Preserve the embedded client's identity after moving it into `rusted-mail`.
// `CARGO_PKG_VERSION` now refers to the outer package, not jmap-client.
static USER_AGENT: &str = "jmap-client/0.4.2";
pub type HttpClientBuilderCustomizer =
    Arc<dyn Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder + Send + Sync>;

#[derive(Debug, PartialEq, Eq)]
pub enum Credentials {
    Basic(String),
    Bearer(String),
}

/// Request URLs taken from one version of the session resource.
struct Endpoints {
    api_url: String,
    upload_url: Vec<URLPart<blob::URLParameter>>,
    download_url: Vec<URLPart<blob::URLParameter>>,
    event_source_url: Vec<URLPart<crate::internal_jmap_client::event_source::URLParameter>>,
    /// Hosts that receive credentials: those of `api_url` and `upload_url`.
    hosts: Vec<String>,
}

/// A session resource that has been downloaded but is not in use yet.
pub struct FetchedSession {
    session: Session,
    endpoints: Endpoints,
}

pub struct Client {
    session: Mutex<Arc<Session>>,
    session_url: String,
    endpoints: Endpoints,
    session_updated: AtomicBool,
    trusted_hosts: Arc<HashSet<String>>,

    headers: header::HeaderMap,
    default_account_id: String,
    timeout: Duration,
    pub(crate) accept_invalid_certs: bool,
    pub(crate) http_client_builder_customizer: Option<HttpClientBuilderCustomizer>,

    #[cfg(any())]
    pub(crate) authorization: String,
    #[cfg(any())]
    pub(crate) ws: tokio::sync::Mutex<Option<crate::internal_jmap_client::client_ws::WsStream>>,
}

pub struct ClientBuilder {
    credentials: Option<Credentials>,
    trusted_hosts: HashSet<String>,
    forwarded_for: Option<String>,
    accept_invalid_certs: bool,
    timeout: Duration,
    http_client_builder_customizer: Option<HttpClientBuilderCustomizer>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    /// Creates a new `ClientBuilder`.
    ///
    /// Setting the credentials is required to connect to the JMAP API.
    pub fn new() -> Self {
        Self {
            credentials: None,
            trusted_hosts: HashSet::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            forwarded_for: None,
            accept_invalid_certs: false,
            http_client_builder_customizer: None,
        }
    }

    /// Set up client credentials to connect to the JMAP API.
    ///
    /// The JMAP API URL is set using the [`ClientBuilder.connect()`](struct.ClientBuilder.html#method.connect) method.
    ///
    /// # Bearer authentication
    /// Pass a `&str` with the API Token.
    ///
    /// ```ignore
    /// Client::new().credentials("some-api-token");
    /// ```
    ///
    /// Or use the longer form by using [`Credentials::bearer()`](enum.Credentials.html#method.bearer).
    /// ```ignore
    /// let credentials = Credentials::bearer("some-api-token");
    /// Client::new().credentials(credentials);
    /// ```
    ///
    /// # Basic authentication
    /// Pass a `(&str, &str)` tuple, with the first position containing a username and the second containing a password.
    ///
    /// **It is not suggested to use this approach in production;** instead, if possible, use [Bearer authentication](struct.ClientBuilder.html#bearer-authentication).
    ///
    /// ```ignore
    /// Client::new().credentials(("user@domain.com", "password"));
    /// ```
    ///
    /// Or use the longer form by using [`Credentials::basic()`](enum.Credentials.html#method.basic).
    /// ```ignore
    /// let credentials = Credentials::basic("user@domain.com", "password");
    /// Client::new().credentials(credentials);
    /// ```
    pub fn credentials(mut self, credentials: impl Into<Credentials>) -> Self {
        self.credentials = Some(credentials.into());
        self
    }

    /// Set a timeout for all the requests to the JMAP API.
    ///
    /// The timeout can be changed after the `Client` has been created by using [`Client.set_timeout()`](struct.Client.html#method.set_timeout).
    ///
    /// By default the timeout is 10 seconds.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Accepts invalid certificates for all the requests to the JMAP API.
    ///
    /// By default certificates are validated.
    ///
    /// # Warning
    /// **It is not suggested to use this approach in production;** this method should be used only for testing and as a last resort.
    ///
    /// [Read more in the reqwest docs](https://docs.rs/reqwest/latest/reqwest/struct.ClientBuilder.html#method.danger_accept_invalid_certs)
    pub fn accept_invalid_certs(mut self, accept_invalid_certs: bool) -> Self {
        self.accept_invalid_certs = accept_invalid_certs;
        self
    }

    /// Set a list of trusted hosts that will be checked when a redirect leaves the current origin.
    ///
    /// Trusted hosts receive the credentials when session discovery redirects to them.
    ///
    /// The list can be changed after the `Client` has been created by using [`Client.set_follow_redirects()`](struct.Client.html#method.set_follow_redirects).
    ///
    /// The client will follow at most 5 redirects.
    pub fn follow_redirects(
        mut self,
        trusted_hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.trusted_hosts = trusted_hosts
            .into_iter()
            .map(std::convert::Into::into)
            .collect();
        self
    }

    /// Set the originating IP address of the client connecting to the JMAP API.
    pub fn forwarded_for(mut self, forwarded_for: IpAddr) -> Self {
        self.forwarded_for = Some(match forwarded_for {
            IpAddr::V4(addr) => format!("for={addr}"),
            IpAddr::V6(addr) => format!("for=\"{addr}\""),
        });
        self
    }

    /// Customize the reqwest client builder used for all HTTP requests.
    pub fn http_client_builder_customizer(
        mut self,
        customizer: impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder + Send + Sync + 'static,
    ) -> Self {
        self.http_client_builder_customizer = Some(Arc::new(customizer));
        self
    }

    /// Connects to the JMAP API Session URL.
    ///
    /// `url` is either a server base URL, to which `/.well-known/jmap` is
    /// appended, or the URL of the session resource itself.
    ///
    /// Setting up [Credentials](struct.ClientBuilder.html#method.credentials) must be done before calling this function.
    pub async fn connect(self, url: &str) -> crate::internal_jmap_client::Result<Client> {
        let authorization = match self.credentials.expect("Missing credentials") {
            Credentials::Basic(s) => format!("Basic {s}"),
            Credentials::Bearer(s) => format!("Bearer {s}"),
        };
        let mut headers = header::HeaderMap::new();
        headers.insert(
            header::USER_AGENT,
            header::HeaderValue::from_static(USER_AGENT),
        );
        let mut authorization = header::HeaderValue::from_str(&authorization).map_err(|_| {
            Error::Internal("Credentials are not valid in an HTTP header.".to_string())
        })?;
        authorization.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, authorization);
        if let Some(forwarded_for) = self.forwarded_for {
            headers.insert(
                header::FORWARDED,
                header::HeaderValue::from_str(&forwarded_for).unwrap(),
            );
        }

        let trusted_hosts = Arc::new(self.trusted_hosts);

        let session_url = session_resource_url(url)?.to_string();
        let http_client_builder_customizer = self.http_client_builder_customizer.clone();
        let FetchedSession { session, endpoints } = fetch_session(
            apply_http_client_builder_customizer(
                HttpClient::builder()
                    .timeout(self.timeout)
                    .danger_accept_invalid_certs(self.accept_invalid_certs)
                    .default_headers(headers.clone()),
                &http_client_builder_customizer,
            ),
            &session_url,
            &trusted_hosts,
        )
        .await?;

        let default_account_id = select_mail_account(&session).unwrap_or_default();

        headers.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );

        Ok(Client {
            session: Mutex::new(Arc::new(session)),
            endpoints,
            session_url,
            session_updated: true.into(),
            accept_invalid_certs: self.accept_invalid_certs,
            trusted_hosts,
            #[cfg(any())]
            authorization,
            timeout: self.timeout,
            headers,
            default_account_id,
            http_client_builder_customizer,
            #[cfg(any())]
            ws: None.into(),
        })
    }
}

impl Client {
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> ClientBuilder {
        ClientBuilder::new()
    }

    pub fn set_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.timeout = timeout;
        self
    }

    pub fn set_follow_redirects(
        &mut self,
        trusted_hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> &mut Self {
        self.trusted_hosts = Arc::new(
            trusted_hosts
                .into_iter()
                .map(std::convert::Into::into)
                .collect(),
        );
        self
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn session(&self) -> Arc<Session> {
        self.session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn session_url(&self) -> &str {
        &self.session_url
    }

    pub fn headers(&self) -> &header::HeaderMap {
        &self.headers
    }

    pub(crate) fn redirect_policy(&self) -> redirect::Policy {
        let trusted_hosts = self.trusted_hosts.clone();
        redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                attempt.error("Too many redirects.")
            } else if redirect_allowed(attempt.url(), attempt.previous(), &trusted_hosts) {
                attempt.follow()
            } else {
                let message = format!(
                    "Aborting redirect request to unknown host '{}'.",
                    attempt.url().host_str().unwrap_or("")
                );
                attempt.error(message)
            }
        })
    }

    pub async fn send<R>(
        &self,
        request: &request::Request<'_>,
    ) -> crate::internal_jmap_client::Result<response::Response<R>>
    where
        R: DeserializeOwned,
    {
        let response: response::Response<R> = serde_json::from_slice(
            &Client::handle_error(
                self.customize_http_client_builder(
                    HttpClient::builder()
                        .redirect(self.redirect_policy())
                        .danger_accept_invalid_certs(self.accept_invalid_certs)
                        .timeout(self.timeout)
                        .default_headers(self.headers.clone()),
                )
                .build()?
                .post(&self.endpoints.api_url)
                .body(serde_json::to_string(&request)?)
                .send()
                .await?,
            )
            .await?
            .bytes()
            .await?,
        )?;

        if response.session_state()
            != self
                .session
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .state()
        {
            self.session_updated.store(false, Ordering::Relaxed);
        }

        Ok(response)
    }

    /// Downloads the current session resource without switching to it, so that
    /// the caller can vet its hosts first.
    pub async fn fetch_session(&self) -> crate::internal_jmap_client::Result<FetchedSession> {
        fetch_session(
            self.customize_http_client_builder(
                HttpClient::builder()
                    .timeout(self.timeout)
                    .danger_accept_invalid_certs(self.accept_invalid_certs)
                    .default_headers(self.headers.clone()),
            ),
            &self.session_url,
            &self.trusted_hosts,
        )
        .await
    }

    /// Switches to a fetched session, including its request URLs.
    pub fn install_session(&mut self, fetched: FetchedSession) {
        self.session = Mutex::new(Arc::new(fetched.session));
        self.endpoints = fetched.endpoints;
        self.session_updated.store(true, Ordering::Relaxed);
    }

    /// Hosts, taken from the session resource, that API requests and uploads go to.
    pub fn endpoint_hosts(&self) -> &[String] {
        &self.endpoints.hosts
    }

    /// Builds an offline client from a session resource.
    #[cfg(test)]
    pub(crate) fn from_session_json(session: serde_json::Value) -> Client {
        let session: Session = serde_json::from_value(session).unwrap();
        let session_url = "https://jmap.example.com/.well-known/jmap".to_string();
        Client {
            endpoints: Endpoints::new(&session, &Url::parse(&session_url).unwrap()).unwrap(),
            default_account_id: select_mail_account(&session).unwrap_or_default(),
            session: Mutex::new(Arc::new(session)),
            session_url,
            session_updated: true.into(),
            trusted_hosts: Arc::default(),
            headers: header::HeaderMap::new(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            accept_invalid_certs: false,
            http_client_builder_customizer: None,
        }
    }

    pub fn is_session_updated(&self) -> bool {
        self.session_updated.load(Ordering::Relaxed)
    }

    pub fn set_default_account_id(&mut self, defaul_account_id: impl Into<String>) -> &mut Self {
        self.default_account_id = defaul_account_id.into();
        self
    }

    pub fn default_account_id(&self) -> &str {
        &self.default_account_id
    }

    pub fn build(&self) -> Request<'_> {
        Request::new(self)
    }

    pub fn download_url(&self) -> &[URLPart<blob::URLParameter>] {
        &self.endpoints.download_url
    }

    pub fn upload_url(&self) -> &[URLPart<blob::URLParameter>] {
        &self.endpoints.upload_url
    }

    pub(crate) fn customize_http_client_builder(
        &self,
        builder: reqwest::ClientBuilder,
    ) -> reqwest::ClientBuilder {
        apply_http_client_builder_customizer(builder, &self.http_client_builder_customizer)
    }

    pub fn event_source_url(
        &self,
    ) -> &[URLPart<crate::internal_jmap_client::event_source::URLParameter>] {
        &self.endpoints.event_source_url
    }

    pub async fn handle_error(response: Response) -> crate::internal_jmap_client::Result<Response> {
        if response.status().is_success() {
            Ok(response)
        } else {
            let status = response.status();
            let is_problem = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next())
                .is_some_and(|media_type| {
                    media_type
                        .trim()
                        .eq_ignore_ascii_case("application/problem+json")
                });
            if is_problem && let Ok(problem) = serde_json::from_slice(&response.bytes().await?) {
                return Err(Error::Problem(problem));
            }
            Err(Error::Server(status.to_string()))
        }
    }
}

fn apply_http_client_builder_customizer(
    builder: reqwest::ClientBuilder,
    customizer: &Option<HttpClientBuilderCustomizer>,
) -> reqwest::ClientBuilder {
    // Every JMAP request carries credentials and MUST use https (RFC 8620 section 1.7).
    let builder = builder.https_only(true);
    match customizer {
        Some(customizer) => customizer(builder),
        None => builder,
    }
}

/// Returns the session resource URL for a configured server or session URL.
fn session_resource_url(url: &str) -> crate::internal_jmap_client::Result<Url> {
    let mut url =
        Url::parse(url).map_err(|err| Error::Internal(format!("Invalid session URL: {err}")))?;
    if matches!(url.path(), "" | "/") {
        url.set_path("/.well-known/jmap");
    }
    Ok(url)
}

/// Allows redirects to a trusted host or back to an origin already contacted.
fn redirect_allowed(next: &Url, previous: &[Url], trusted_hosts: &HashSet<String>) -> bool {
    next.scheme() == "https"
        && (previous.iter().any(|url| url.origin() == next.origin())
            || next
                .host_str()
                .is_some_and(|host| trusted_hosts.contains(host)))
}

/// Downloads the session resource, following redirects.
///
/// Redirects are followed here rather than by reqwest, which drops the
/// `Authorization` header whenever the origin changes. Only explicitly trusted
/// hosts can receive it.
async fn fetch_session(
    builder: reqwest::ClientBuilder,
    session_url: &str,
    trusted_hosts: &HashSet<String>,
) -> crate::internal_jmap_client::Result<FetchedSession> {
    let http = builder.redirect(redirect::Policy::none()).build()?;
    let mut url = session_resource_url(session_url)?;
    let mut previous = Vec::new();
    let response = loop {
        let response = http.get(url.clone()).send().await?;
        let location = match response.status().as_u16() {
            301 | 302 | 303 | 307 | 308 => response
                .headers()
                .get(header::LOCATION)
                .and_then(|location| location.to_str().ok()),
            _ => None,
        };
        let Some(location) = location else {
            break response;
        };
        let next = url
            .join(location)
            .map_err(|err| Error::Server(format!("Invalid redirect location: {err}")))?;
        previous.push(url);
        if previous.len() > MAX_REDIRECTS {
            return Err(Error::Server("Too many redirects.".to_string()));
        }
        if !redirect_allowed(&next, &previous, trusted_hosts) {
            return Err(Error::Server(format!(
                "Aborting redirect request to unknown host '{}'.",
                next.host_str().unwrap_or("")
            )));
        }
        url = next;
    };
    let session: Session =
        serde_json::from_slice(&Client::handle_error(response).await?.bytes().await?)?;
    let endpoints = Endpoints::new(&session, &url)?;
    Ok(FetchedSession { session, endpoints })
}

/// Resolves a session URL or URI template against the session resource and
/// requires https. Templates cannot go through `Url::join`, which escapes braces.
fn resolve_endpoint(
    base: &Url,
    value: &str,
) -> crate::internal_jmap_client::Result<(String, String)> {
    let resolved = if value.starts_with('/') && !value.starts_with("//") {
        format!("{}{value}", base.origin().ascii_serialization())
    } else {
        value.to_string()
    };
    let host = Url::parse(&resolved)
        .ok()
        .filter(|url| url.scheme() == "https")
        .and_then(|url| url.host_str().map(ToOwned::to_owned))
        .ok_or_else(|| {
            Error::Server(format!(
                "Session resource contains an invalid or insecure URL: {value}"
            ))
        })?;
    // IPv6 hosts are bracketed in URLs.
    let host = host.trim_matches(['[', ']']).to_string();
    Ok((resolved, host))
}

impl Endpoints {
    fn new(session: &Session, base: &Url) -> crate::internal_jmap_client::Result<Self> {
        let (api_url, api_host) = resolve_endpoint(base, session.api_url())?;
        let (upload_url, upload_host) = resolve_endpoint(base, session.upload_url())?;
        let mut hosts = vec![api_host, upload_host];
        hosts.dedup();
        Ok(Endpoints {
            api_url,
            upload_url: URLPart::parse(&upload_url)?,
            download_url: URLPart::parse(session.download_url())?,
            event_source_url: URLPart::parse(session.event_source_url())?,
            hosts,
        })
    }
}

impl FetchedSession {
    pub fn hosts(&self) -> &[String] {
        &self.endpoints.hosts
    }
}

/// Picks the account for mail methods: the primary mail account, else the only
/// account that supports mail.
fn select_mail_account(session: &Session) -> Option<String> {
    let mail = URI::Mail;
    if let Some((_, id)) = session
        .primary_accounts()
        .find(|(capability, _)| capability.as_str() == mail.as_ref())
    {
        return Some(id.clone());
    }
    let mut candidates = session.accounts().filter(|id| {
        session
            .account(id)
            .is_some_and(|account| account.capability(mail.as_ref()).is_some())
    });
    match (candidates.next(), candidates.next()) {
        (Some(id), None) => Some(id.clone()),
        _ => None,
    }
}

impl Credentials {
    pub fn basic(username: &str, password: &str) -> Self {
        Credentials::Basic(general_purpose::STANDARD.encode(format!("{username}:{password}")))
    }

    pub fn bearer(token: impl Into<String>) -> Self {
        Credentials::Bearer(token.into())
    }
}

impl From<&str> for Credentials {
    fn from(s: &str) -> Self {
        Credentials::bearer(s.to_string())
    }
}

impl From<String> for Credentials {
    fn from(s: String) -> Self {
        Credentials::bearer(s)
    }
}

impl From<(&str, &str)> for Credentials {
    fn from((username, password): (&str, &str)) -> Self {
        Credentials::basic(username, password)
    }
}

impl From<(String, String)> for Credentials {
    fn from((username, password): (String, String)) -> Self {
        Credentials::basic(&username, &password)
    }
}

#[cfg(test)]
mod tests {
    use crate::internal_jmap_client::core::response::{Response, TaggedMethodResponse};

    #[test]
    fn test_deserialize() {
        let _r: Response<TaggedMethodResponse> = serde_json::from_slice(
            br#"{"sessionState": "123", "methodResponses": [[ "Email/query", {
                "accountId": "A1",
                "queryState": "abcdefg",
                "canCalculateChanges": true,
                "position": 0,
                "total": 101,
                "ids": [ "msg1023", "msg223", "msg110", "msg93", "msg91",
                    "msg38", "msg36", "msg33", "msg11", "msg1" ]
            }, "t0" ],
            [ "Email/get", {
                "accountId": "A1",
                "state": "123456",
                "list": [{
                    "id": "msg1023",
                    "threadId": "trd194"
                }, {
                    "id": "msg223",
                    "threadId": "trd114"
                }
                ],
                "notFound": []
            }, "t1" ],
            [ "Thread/get", {
                "accountId": "A1",
                "state": "123456",
                "list": [{
                    "id": "trd194",
                    "emailIds": [ "msg1020", "msg1021", "msg1023" ]
                }, {
                    "id": "trd114",
                    "emailIds": [ "msg201", "msg223" ]
                }
                ],
                "notFound": []
            }, "t2" ]]}"#,
        )
        .unwrap();
    }
}
