//! POP3 session JNI entrypoints.

use std::sync::Arc;
use std::sync::atomic::AtomicI64;
use std::time::Duration;

use dashmap::DashMap;
use rusted_mail::{
    BodyOptions, Credentials, Error, MailEngine, Pop3AccountConfig, Pop3Capabilities,
    Pop3MailboxStatus, Pop3Message, Pop3MessageInfo, Pop3ServerConfig, Pop3Session, Pop3TlsMode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use super::super::{
    EnvUnowned, JClass, JObject, JString, capture_continuation, native_async,
    next_random_positive_id, parse_jstring, parse_positive_u32_jlong, sys,
};

type SharedPop3Session = Arc<Mutex<Option<Pop3Session>>>;

static POP3_SESSIONS: std::sync::LazyLock<DashMap<i64, SharedPop3Session>> =
    std::sync::LazyLock::new(DashMap::new);
static NEXT_POP3_SESSION_ID: AtomicI64 = AtomicI64::new(1);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pop3ConfigRequest {
    email: String,
    #[serde(default)]
    username: Option<String>,
    credential: CredentialRequest,
    server: Pop3ServerRequest,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum CredentialRequest {
    Password {
        secret: String,
    },
    OAuth {
        #[serde(rename = "accessToken")]
        access_token: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pop3ServerRequest {
    host: String,
    port: u16,
    tls: Pop3TlsRequest,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Pop3TlsRequest {
    Tls,
    StartTls,
    PlainText,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pop3BodyOptionsRequest {
    include_raw: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Pop3OpenSessionResponse {
    session_id: i64,
}

const fn default_timeout_ms() -> u64 {
    30_000
}

impl Pop3ConfigRequest {
    fn into_account(self) -> Result<Pop3AccountConfig, Error> {
        let credentials = match self.credential {
            CredentialRequest::Password { secret } => Credentials::password(secret),
            CredentialRequest::OAuth { access_token } => Credentials::oauth(access_token),
        };
        let tls = match self.server.tls {
            Pop3TlsRequest::Tls => Pop3TlsMode::Tls,
            Pop3TlsRequest::StartTls => Pop3TlsMode::StartTls,
            Pop3TlsRequest::PlainText => Pop3TlsMode::PlainText,
        };
        let server = Pop3ServerConfig::new(self.server.host, self.server.port, tls)
            .timeout(Duration::from_millis(self.server.timeout_ms))?;
        let mut builder = Pop3AccountConfig::builder(self.email)
            .credentials(credentials)
            .server(server);
        if let Some(username) = self.username {
            builder = builder.username(username);
        }
        builder.build()
    }
}

fn parse_pop3_account(config_json: &str) -> Result<Pop3AccountConfig, Error> {
    serde_json::from_str::<Pop3ConfigRequest>(config_json)
        .map_err(|error| Error::InvalidRequest(format!("invalid POP3 configuration: {error}")))?
        .into_account()
}

fn parse_pop3_body_options(options_json: &str) -> Result<BodyOptions, Error> {
    let request: Pop3BodyOptionsRequest = serde_json::from_str(options_json)
        .map_err(|error| Error::InvalidRequest(format!("invalid POP3 body options: {error}")))?;
    Ok(BodyOptions::default().include_raw(request.include_raw))
}

fn get_pop3_session(session_id: i64) -> Result<SharedPop3Session, Error> {
    POP3_SESSIONS
        .get(&session_id)
        .map(|session| Arc::clone(session.value()))
        .ok_or(Error::NotFound)
}

async fn pop3_open_session(config_json: String) -> Result<Pop3OpenSessionResponse, Error> {
    let account = parse_pop3_account(&config_json)?;
    let session = MailEngine::new().connect_pop3(account).await?;
    let session_id =
        next_random_positive_id(&NEXT_POP3_SESSION_ID, |id| POP3_SESSIONS.contains_key(&id));
    POP3_SESSIONS.insert(session_id, Arc::new(Mutex::new(Some(session))));
    Ok(Pop3OpenSessionResponse { session_id })
}

async fn pop3_capabilities(session_id: i64) -> Result<Pop3Capabilities, Error> {
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard.as_ref().ok_or(Error::NotFound)?.capabilities().await
}

async fn pop3_status(session_id: i64) -> Result<Pop3MailboxStatus, Error> {
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard.as_ref().ok_or(Error::NotFound)?.status().await
}

async fn pop3_list(session_id: i64) -> Result<Vec<Pop3MessageInfo>, Error> {
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard.as_ref().ok_or(Error::NotFound)?.list().await
}

async fn pop3_retrieve(
    session_id: i64,
    sequence_number: u32,
    options_json: String,
) -> Result<Pop3Message, Error> {
    let options = parse_pop3_body_options(&options_json)?;
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard
        .as_ref()
        .ok_or(Error::NotFound)?
        .retrieve(sequence_number, options)
        .await
}

async fn pop3_retrieve_raw(session_id: i64, sequence_number: u32) -> Result<Vec<u8>, Error> {
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard
        .as_ref()
        .ok_or(Error::NotFound)?
        .retrieve_raw(sequence_number)
        .await
}

async fn pop3_delete(session_id: i64, sequence_number: u32) -> Result<Value, Error> {
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard
        .as_ref()
        .ok_or(Error::NotFound)?
        .delete(sequence_number)
        .await?;
    Ok(serde_json::json!({}))
}

async fn pop3_reset(session_id: i64) -> Result<Value, Error> {
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard.as_ref().ok_or(Error::NotFound)?.reset().await?;
    Ok(serde_json::json!({}))
}

async fn pop3_noop(session_id: i64) -> Result<Value, Error> {
    let session = get_pop3_session(session_id)?;
    let guard = session.lock().await;
    guard.as_ref().ok_or(Error::NotFound)?.noop().await?;
    Ok(serde_json::json!({}))
}

async fn pop3_close_session(session_id: i64) -> Result<Value, Error> {
    let (_, session) = POP3_SESSIONS.remove(&session_id).ok_or(Error::NotFound)?;
    let mut guard = session.lock().await;
    let session = guard.take().ok_or(Error::NotFound)?;
    session.close().await?;
    Ok(serde_json::json!({}))
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_pop3OpenSession<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Pop3OpenSessionResponse, _>("pop3OpenSession", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let config_json = parse_jstring(env, config_json)?;
        Ok((vm, continuation, pop3_open_session(config_json)))
    })
}

macro_rules! pop3_session_export {
    ($function:ident, $java_name:ident, $operation:literal, $result:ty, $call:ident) => {
        #[doc(hidden)]
        #[unsafe(no_mangle)]
        pub extern "system" fn $java_name<'local>(
            env: EnvUnowned<'local>,
            _class: JClass<'local>,
            session_id: sys::jlong,
            continuation: JObject<'local>,
        ) -> sys::jlong {
            native_async::<$result, _>($operation, env, |env| {
                let vm = env.get_java_vm()?;
                let continuation = capture_continuation(env, continuation)?;
                Ok((vm, continuation, $call(session_id)))
            })
        }
    };
}

pop3_session_export!(
    pop3_capabilities_export,
    Java_dev_mailjni_MailNative_pop3Capabilities,
    "pop3Capabilities",
    Pop3Capabilities,
    pop3_capabilities
);
pop3_session_export!(
    pop3_status_export,
    Java_dev_mailjni_MailNative_pop3Status,
    "pop3Status",
    Pop3MailboxStatus,
    pop3_status
);
pop3_session_export!(
    pop3_list_export,
    Java_dev_mailjni_MailNative_pop3List,
    "pop3List",
    Vec<Pop3MessageInfo>,
    pop3_list
);
pop3_session_export!(
    pop3_reset_export,
    Java_dev_mailjni_MailNative_pop3Reset,
    "pop3Reset",
    Value,
    pop3_reset
);
pop3_session_export!(
    pop3_noop_export,
    Java_dev_mailjni_MailNative_pop3Noop,
    "pop3Noop",
    Value,
    pop3_noop
);
pop3_session_export!(
    pop3_close_export,
    Java_dev_mailjni_MailNative_pop3CloseSession,
    "pop3CloseSession",
    Value,
    pop3_close_session
);

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_pop3Retrieve<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    sequence_number: sys::jlong,
    options_json: JString<'local>,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Pop3Message, _>("pop3Retrieve", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        let options_json = parse_jstring(env, options_json)?;
        Ok((vm, continuation, async move {
            let sequence_number = parse_positive_u32_jlong(sequence_number, "sequenceNumber")?;
            pop3_retrieve(session_id, sequence_number, options_json).await
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_pop3RetrieveRaw<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    sequence_number: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Vec<u8>, _>("pop3RetrieveRaw", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, async move {
            let sequence_number = parse_positive_u32_jlong(sequence_number, "sequenceNumber")?;
            pop3_retrieve_raw(session_id, sequence_number).await
        }))
    })
}

#[doc(hidden)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_mailjni_MailNative_pop3Delete<'local>(
    env: EnvUnowned<'local>,
    _class: JClass<'local>,
    session_id: sys::jlong,
    sequence_number: sys::jlong,
    continuation: JObject<'local>,
) -> sys::jlong {
    native_async::<Value, _>("pop3Delete", env, |env| {
        let vm = env.get_java_vm()?;
        let continuation = capture_continuation(env, continuation)?;
        Ok((vm, continuation, async move {
            let sequence_number = parse_positive_u32_jlong(sequence_number, "sequenceNumber")?;
            pop3_delete(session_id, sequence_number).await
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_password_config_and_body_options() {
        let account = parse_pop3_account(
            r#"{
                "email":"alice@example.com",
                "username":"alice",
                "credential":{"type":"password","secret":"secret"},
                "server":{"host":"127.0.0.1","port":110,"tls":"plainText","timeoutMs":5000}
            }"#,
        )
        .unwrap();
        assert_eq!(account.email(), "alice@example.com");
        assert_eq!(account.username(), "alice");
        assert_eq!(account.server().tls_mode(), Pop3TlsMode::PlainText);
        assert_eq!(
            account.server().connection_timeout(),
            Duration::from_secs(5)
        );

        assert!(parse_pop3_body_options(r#"{"includeRaw":true}"#).is_ok());
    }

    #[test]
    fn rejects_oauth_and_zero_timeout() {
        let oauth = parse_pop3_account(
            r#"{
                "email":"alice@example.com",
                "credential":{"type":"oAuth","accessToken":"token"},
                "server":{"host":"localhost","port":110,"tls":"plainText"}
            }"#,
        );
        assert!(matches!(oauth, Err(Error::UnsupportedAuth(_))), "{oauth:?}");

        let zero_timeout = parse_pop3_account(
            r#"{
                "email":"alice@example.com",
                "credential":{"type":"password","secret":"secret"},
                "server":{"host":"localhost","port":110,"tls":"plainText","timeoutMs":0}
            }"#,
        );
        assert!(matches!(zero_timeout, Err(Error::InvalidRequest(_))));
    }
}
