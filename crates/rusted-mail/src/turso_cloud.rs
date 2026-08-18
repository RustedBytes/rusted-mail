use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::{Client, Method};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::dns_config::{current_runtime_config, reqwest_client_builder_with_config};
use crate::error::MailJniError;
use crate::network_security::{limited_response_bytes, validate_public_https_url};

const DEFAULT_BASE_URL: &str = "https://api.turso.tech/v1/";
const USER_AGENT_VALUE: &str = "rusted-mail-turso-cloud";
const TURSO_CLOUD_TIMEOUT_SECONDS: u64 = 30;
const MAX_TURSO_CLOUD_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'/');

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TursoCloudConfig {
    org: Option<String>,
    org_id: Option<String>,
    token: String,
    base_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TursoCloudRequest {
    operation: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    body: Value,
}

struct Endpoint {
    method: Method,
    path: String,
    absolute_url: Option<String>,
    auth: AuthMode,
    body: Option<Value>,
    query: Vec<(String, String)>,
}

enum AuthMode {
    Config,
    Override(String),
    None,
}

pub(crate) async fn turso_cloud_request(
    config_json: String,
    request_json: String,
) -> Result<Value, MailJniError> {
    let config: TursoCloudConfig = serde_json::from_str(&config_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let request: TursoCloudRequest = serde_json::from_str(&request_json)
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    let endpoint = endpoint_for(&config, &request)?;
    execute(&config, endpoint).await
}

fn endpoint_for(
    config: &TursoCloudConfig,
    request: &TursoCloudRequest,
) -> Result<Endpoint, MailJniError> {
    let org = organization(config)?;
    let params = &request.params;
    let Some((resource, action)) = request.operation.split_once('.') else {
        return unsupported_operation(&request.operation);
    };

    match resource {
        "apiTokens" => api_token_endpoint(action, params),
        "organizations" => organization_endpoint(action, &org, params, &request.body),
        "locations" => location_endpoint(action),
        "groups" => group_endpoint(action, &org, params, &request.body),
        "databases" => database_endpoint(action, &org, params, &request.body),
        _ => unsupported_operation(&request.operation),
    }
}

fn api_token_endpoint(action: &str, params: &Value) -> Result<Endpoint, MailJniError> {
    match action {
        "list" => Ok(endpoint(Method::GET, "auth/api-tokens")),
        "create" => Ok(endpoint(
            Method::POST,
            format!("auth/api-tokens/{}", segment(required_str(params, "name")?)),
        )),
        "revoke" => Ok(endpoint(
            Method::DELETE,
            format!("auth/api-tokens/{}", segment(required_str(params, "name")?)),
        )),
        "validate" => Ok(Endpoint {
            method: Method::GET,
            path: "auth/api-tokens/validate".to_string(),
            absolute_url: None,
            auth: AuthMode::Override(required_str(params, "token")?.to_string()),
            body: None,
            query: Vec::new(),
        }),
        _ => unsupported_operation(&format!("apiTokens.{action}")),
    }
}

fn organization_endpoint(
    action: &str,
    org: &str,
    params: &Value,
    body: &Value,
) -> Result<Endpoint, MailJniError> {
    match action {
        "list" => Ok(endpoint(Method::GET, "organizations")),
        "update" => Ok(with_body(
            Method::PATCH,
            format!("organizations/{}", segment(org)),
            body.clone(),
        )),
        "delete" => Ok(endpoint(
            Method::DELETE,
            format!("organizations/{}", segment(org)),
        )),
        "members" => Ok(endpoint(
            Method::GET,
            format!("organizations/{}/members", segment(org)),
        )),
        "addMember" => organization_member_endpoint(org, params),
        "removeMember" => Ok(endpoint(
            Method::DELETE,
            format!(
                "organizations/{}/members/{}",
                segment(org),
                segment(required_str(params, "username")?)
            ),
        )),
        "listInvites" => Ok(endpoint(
            Method::GET,
            format!("../v2/organizations/{}/invites", segment(org)),
        )),
        "inviteUser" => organization_invite_endpoint(org, params),
        "deleteInvite" => Ok(endpoint(
            Method::DELETE,
            format!(
                "../v2/organizations/{}/invites/{}",
                segment(org),
                segment(required_str(params, "email")?)
            ),
        )),
        "invoices" => Ok(endpoint(
            Method::GET,
            format!("organizations/{}/invoices", segment(org)),
        )),
        _ => unsupported_operation(&format!("organizations.{action}")),
    }
}

fn organization_member_endpoint(org: &str, params: &Value) -> Result<Endpoint, MailJniError> {
    let username = required_str(params, "username")?;
    let role = optional_str(params, "role").unwrap_or("member");
    Ok(with_body(
        Method::POST,
        format!(
            "organizations/{}/members/{}",
            segment(org),
            segment(username)
        ),
        json!({
            "member": username,
            "role": role
        }),
    ))
}

fn organization_invite_endpoint(org: &str, params: &Value) -> Result<Endpoint, MailJniError> {
    let email = required_str(params, "email")?;
    let role = optional_str(params, "role").unwrap_or("member");
    Ok(with_body(
        Method::POST,
        format!("../v2/organizations/{}/invites", segment(org)),
        json!({
            "email": email,
            "role": role
        }),
    ))
}

fn location_endpoint(action: &str) -> Result<Endpoint, MailJniError> {
    match action {
        "list" => Ok(endpoint(Method::GET, "locations")),
        "closest" => Ok(Endpoint {
            method: Method::GET,
            path: String::new(),
            absolute_url: Some("https://region.turso.io/".to_string()),
            auth: AuthMode::None,
            body: None,
            query: Vec::new(),
        }),
        _ => unsupported_operation(&format!("locations.{action}")),
    }
}

fn group_endpoint(
    action: &str,
    org: &str,
    params: &Value,
    body: &Value,
) -> Result<Endpoint, MailJniError> {
    match action {
        "list" => Ok(endpoint(
            Method::GET,
            format!("organizations/{}/groups", segment(org)),
        )),
        "get" => Ok(endpoint(Method::GET, group_path(org, params)?)),
        "create" => Ok(with_body(
            Method::POST,
            format!("organizations/{}/groups", segment(org)),
            body.clone(),
        )),
        "delete" => Ok(endpoint(Method::DELETE, group_path(org, params)?)),
        "addLocation" => Ok(endpoint(Method::POST, group_location_path(org, params)?)),
        "removeLocation" => Ok(endpoint(Method::DELETE, group_location_path(org, params)?)),
        "createToken" => Ok(token_endpoint(
            format!("{}/auth/tokens", group_path(org, params)?),
            params,
            body,
        )),
        "rotateTokens" => Ok(endpoint(
            Method::POST,
            format!("{}/auth/rotate", group_path(org, params)?),
        )),
        _ => unsupported_operation(&format!("groups.{action}")),
    }
}

fn group_path(org: &str, params: &Value) -> Result<String, MailJniError> {
    Ok(format!(
        "organizations/{}/groups/{}",
        segment(org),
        segment(required_str(params, "name")?)
    ))
}

fn group_location_path(org: &str, params: &Value) -> Result<String, MailJniError> {
    Ok(format!(
        "{}/locations/{}",
        group_path(org, params)?,
        segment(required_str(params, "location")?)
    ))
}

fn database_endpoint(
    action: &str,
    org: &str,
    params: &Value,
    body: &Value,
) -> Result<Endpoint, MailJniError> {
    match action {
        "list" => Ok(database_list_endpoint(org, params)),
        "get" => Ok(endpoint(Method::GET, database_path(org, params)?)),
        "create" => Ok(with_body(
            Method::POST,
            format!("organizations/{}/databases", segment(org)),
            body.clone(),
        )),
        "updateVersion" => Ok(endpoint(
            Method::POST,
            format!("{}/update", database_path(org, params)?),
        )),
        "delete" => Ok(endpoint(Method::DELETE, database_path(org, params)?)),
        "listInstances" => Ok(endpoint(
            Method::GET,
            format!("{}/instances", database_path(org, params)?),
        )),
        "getInstance" => Ok(endpoint(Method::GET, database_instance_path(org, params)?)),
        "createToken" => Ok(token_endpoint(
            format!("{}/auth/tokens", database_path(org, params)?),
            params,
            body,
        )),
        "rotateTokens" => Ok(endpoint(
            Method::POST,
            format!("{}/auth/rotate", database_path(org, params)?),
        )),
        "usage" => database_usage_endpoint(org, params),
        _ => unsupported_operation(&format!("databases.{action}")),
    }
}

fn database_list_endpoint(org: &str, params: &Value) -> Endpoint {
    let mut endpoint = endpoint_value(
        Method::GET,
        format!("organizations/{}/databases", segment(org)),
        None,
    );
    add_optional_query(params, &mut endpoint.query, "schema");
    add_optional_query(params, &mut endpoint.query, "group");
    add_optional_query(params, &mut endpoint.query, "type");
    endpoint
}

fn database_usage_endpoint(org: &str, params: &Value) -> Result<Endpoint, MailJniError> {
    let mut endpoint = endpoint_value(
        Method::GET,
        format!("{}/usage", database_path(org, params)?),
        None,
    );
    add_optional_query(params, &mut endpoint.query, "from");
    add_optional_query(params, &mut endpoint.query, "to");
    Ok(endpoint)
}

fn database_path(org: &str, params: &Value) -> Result<String, MailJniError> {
    Ok(format!(
        "organizations/{}/databases/{}",
        segment(org),
        segment(required_str(params, "name")?)
    ))
}

fn database_instance_path(org: &str, params: &Value) -> Result<String, MailJniError> {
    Ok(format!(
        "{}/instances/{}",
        database_path(org, params)?,
        segment(required_str(params, "instance")?)
    ))
}

fn unsupported_operation<T>(operation: &str) -> Result<T, MailJniError> {
    Err(MailJniError::InvalidRequest(format!(
        "unsupported turso cloud operation: {operation}"
    )))
}

async fn execute(config: &TursoCloudConfig, endpoint: Endpoint) -> Result<Value, MailJniError> {
    let url = build_url(config, &endpoint)?;
    let client = turso_http_client(&current_runtime_config().await)?;
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    if endpoint.body.is_some() {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }

    match endpoint.auth {
        AuthMode::Config => insert_auth_header(&mut headers, &config.token)?,
        AuthMode::Override(token) => insert_auth_header(&mut headers, &token)?,
        AuthMode::None => {}
    }

    let mut builder = client.request(endpoint.method, url).headers(headers);
    if let Some(body) = endpoint.body {
        builder = builder.json(&body);
    }

    let response = builder
        .send()
        .await
        .map_err(|e| MailJniError::Network(e.to_string()))?;
    let status = response.status();
    let body = limited_response_bytes(
        response,
        MAX_TURSO_CLOUD_RESPONSE_BYTES,
        "turso cloud response",
    )
    .await?;
    let body = String::from_utf8_lossy(&body).into_owned();

    if !status.is_success() {
        return Err(MailJniError::Server(format!(
            "turso cloud api returned HTTP {}: {}",
            status.as_u16(),
            response_error_message(&body)
        )));
    }

    if body.trim().is_empty() {
        return Ok(json!({}));
    }

    serde_json::from_str(&body).or_else(|_| Ok(json!({ "raw": body })))
}

fn turso_http_client(config: &crate::models::RuntimeConfig) -> Result<Client, MailJniError> {
    let builder = Client::builder().redirect(Policy::none());
    reqwest_client_builder_with_config(builder, config, Some(TURSO_CLOUD_TIMEOUT_SECONDS * 1000))?
        .build()
        .map_err(|e| MailJniError::Network(e.to_string()))
}

fn build_url(config: &TursoCloudConfig, endpoint: &Endpoint) -> Result<Url, MailJniError> {
    let mut url = if let Some(absolute_url) = &endpoint.absolute_url {
        Url::parse(absolute_url).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?
    } else {
        let mut base_url = config
            .base_url
            .as_deref()
            .unwrap_or(DEFAULT_BASE_URL)
            .to_string();
        if !base_url.ends_with('/') {
            base_url.push('/');
        }
        let base =
            Url::parse(&base_url).map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
        base.join(&endpoint.path)
            .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?
    };

    if !endpoint.query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in &endpoint.query {
            pairs.append_pair(key, value);
        }
    }

    validate_public_https_url(&url, "turso cloud URL")?;
    Ok(url)
}

fn endpoint(method: Method, path: impl Into<String>) -> Endpoint {
    endpoint_value(method, path.into(), None)
}

fn with_body(method: Method, path: impl Into<String>, body: Value) -> Endpoint {
    endpoint_value(method, path.into(), Some(non_null_body(body)))
}

fn endpoint_value(method: Method, path: String, body: Option<Value>) -> Endpoint {
    Endpoint {
        method,
        path,
        absolute_url: None,
        auth: AuthMode::Config,
        body,
        query: Vec::new(),
    }
}

fn token_endpoint(path: String, params: &Value, body: &Value) -> Endpoint {
    let mut endpoint = endpoint_value(Method::POST, path, Some(non_null_body(body.clone())));
    add_optional_query(params, &mut endpoint.query, "expiration");
    add_optional_query(params, &mut endpoint.query, "authorization");
    endpoint
}

fn non_null_body(body: Value) -> Value {
    if body.is_null() { json!({}) } else { body }
}

fn organization(config: &TursoCloudConfig) -> Result<String, MailJniError> {
    config
        .org_id
        .as_ref()
        .or(config.org.as_ref())
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .ok_or_else(|| {
            MailJniError::InvalidRequest(
                "you must provide an organization slug (org) or id (orgId)".to_string(),
            )
        })
}

fn segment(value: &str) -> String {
    utf8_percent_encode(value, PATH_SEGMENT).to_string()
}

fn required_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, MailJniError> {
    optional_str(params, key)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| MailJniError::InvalidRequest(format!("{key} is required")))
}

fn optional_str<'a>(params: &'a Value, key: &str) -> Option<&'a str> {
    params.get(key).and_then(Value::as_str)
}

fn add_optional_query(params: &Value, query: &mut Vec<(String, String)>, key: &str) {
    if let Some(value) = params.get(key).and_then(Value::as_str) {
        query.push((key.to_string(), value.to_string()));
    }
}

fn insert_auth_header(headers: &mut HeaderMap, token: &str) -> Result<(), MailJniError> {
    if token.trim().is_empty() {
        return Err(MailJniError::InvalidRequest(
            "turso cloud token is required".to_string(),
        ));
    }
    let value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|e| MailJniError::InvalidRequest(e.to_string()))?;
    headers.insert(AUTHORIZATION, value);
    Ok(())
}

fn response_error_message(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(Value::as_str)
                .or_else(|| value.get("message").and_then(Value::as_str))
                .map(ToString::to_string)
        })
        .filter(|message| !message.trim().is_empty())
        .unwrap_or_else(|| body.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::AUTHORIZATION;

    fn config() -> TursoCloudConfig {
        TursoCloudConfig {
            org: Some("mail org".to_string()),
            org_id: None,
            token: "api-token".to_string(),
            base_url: Some("https://api.turso.tech/v1".to_string()),
        }
    }

    fn request(operation: &str, params: Value, body: Value) -> TursoCloudRequest {
        TursoCloudRequest {
            operation: operation.to_string(),
            params,
            body,
        }
    }

    #[test]
    fn organization_prefers_org_id_and_rejects_missing_org() {
        let mut config = config();
        config.org_id = Some("org-id".to_string());
        assert_eq!(organization(&config).unwrap(), "org-id");

        config.org = None;
        assert_eq!(organization(&config).unwrap(), "org-id");

        config.org_id = Some(" ".to_string());
        let error = organization(&config).unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(error.to_string().contains("organization slug"));
    }

    #[test]
    fn database_list_endpoint_adds_supported_filters() {
        let endpoint = endpoint_for(
            &config(),
            &request(
                "databases.list",
                json!({
                    "schema": "tenant-schema",
                    "group": "default",
                    "type": "schema",
                    "ignored": "value"
                }),
                Value::Null,
            ),
        )
        .unwrap();

        assert_eq!(endpoint.method, Method::GET);
        assert_eq!(endpoint.path, "organizations/mail%20org/databases");
        assert_eq!(
            endpoint.query,
            vec![
                ("schema".to_string(), "tenant-schema".to_string()),
                ("group".to_string(), "default".to_string()),
                ("type".to_string(), "schema".to_string()),
            ]
        );
        assert!(endpoint.body.is_none());
        assert!(matches!(endpoint.auth, AuthMode::Config));
    }

    #[test]
    fn database_paths_escape_path_segments() {
        let endpoint = endpoint_for(
            &config(),
            &request(
                "databases.get",
                json!({ "name": "db/name with space" }),
                Value::Null,
            ),
        )
        .unwrap();

        assert_eq!(
            endpoint.path,
            "organizations/mail%20org/databases/db%2Fname%20with%20space"
        );
        let url = build_url(&config(), &endpoint).unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.turso.tech/v1/organizations/mail%20org/databases/db%2Fname%20with%20space"
        );
    }

    #[test]
    fn database_create_keeps_json_body_and_normalizes_base_url() {
        let body = json!({
            "name": "mail-cache",
            "group": "default",
            "remote_encryption": {
                "encryption_key": "base64-key",
                "encryption_cipher": "aes256gcm"
            }
        });
        let endpoint = endpoint_for(
            &config(),
            &request("databases.create", Value::Null, body.clone()),
        )
        .unwrap();

        assert_eq!(endpoint.method, Method::POST);
        assert_eq!(endpoint.body.as_ref(), Some(&body));
        let url = build_url(&config(), &endpoint).unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.turso.tech/v1/organizations/mail%20org/databases"
        );
    }

    #[test]
    fn build_url_rejects_insecure_or_local_base_urls() {
        let endpoint = endpoint_for(
            &config(),
            &request(
                "databases.get",
                json!({ "name": "mail-cache" }),
                Value::Null,
            ),
        )
        .unwrap();

        let mut insecure = config();
        insecure.base_url = Some("http://api.turso.tech/v1".to_string());
        assert!(matches!(
            build_url(&insecure, &endpoint),
            Err(MailJniError::InvalidRequest(_))
        ));

        let mut local = config();
        local.base_url = Some("https://127.0.0.1/v1".to_string());
        assert!(matches!(
            build_url(&local, &endpoint),
            Err(MailJniError::InvalidRequest(_))
        ));
    }

    #[test]
    fn token_endpoints_encode_query_and_default_body() {
        let endpoint = endpoint_for(
            &config(),
            &request(
                "groups.createToken",
                json!({
                    "name": "group/default",
                    "expiration": "2w",
                    "authorization": "read-only"
                }),
                Value::Null,
            ),
        )
        .unwrap();

        assert_eq!(
            endpoint.path,
            "organizations/mail%20org/groups/group%2Fdefault/auth/tokens"
        );
        assert_eq!(
            endpoint.query,
            vec![
                ("expiration".to_string(), "2w".to_string()),
                ("authorization".to_string(), "read-only".to_string()),
            ]
        );
        assert_eq!(endpoint.body.as_ref(), Some(&json!({})));
        let url = build_url(&config(), &endpoint).unwrap();
        assert_eq!(
            url.as_str(),
            "https://api.turso.tech/v1/organizations/mail%20org/groups/group%2Fdefault/auth/tokens?expiration=2w&authorization=read-only"
        );
    }

    #[test]
    fn api_token_validate_uses_override_auth_token() {
        let endpoint = endpoint_for(
            &config(),
            &request(
                "apiTokens.validate",
                json!({ "token": "candidate-token" }),
                Value::Null,
            ),
        )
        .unwrap();

        assert_eq!(endpoint.method, Method::GET);
        assert_eq!(endpoint.path, "auth/api-tokens/validate");
        match endpoint.auth {
            AuthMode::Override(token) => assert_eq!(token, "candidate-token"),
            _ => panic!("expected override auth"),
        }
    }

    #[test]
    fn closest_location_uses_absolute_unauthenticated_url() {
        let endpoint = endpoint_for(
            &config(),
            &request("locations.closest", Value::Null, Value::Null),
        )
        .unwrap();

        assert_eq!(endpoint.method, Method::GET);
        assert_eq!(
            endpoint.absolute_url.as_deref(),
            Some("https://region.turso.io/")
        );
        assert!(matches!(endpoint.auth, AuthMode::None));
        assert_eq!(
            build_url(&config(), &endpoint).unwrap().as_str(),
            "https://region.turso.io/"
        );
    }

    #[test]
    fn organization_member_endpoints_default_and_override_role() {
        let default_role = endpoint_for(
            &config(),
            &request(
                "organizations.addMember",
                json!({ "username": "alice" }),
                Value::Null,
            ),
        )
        .unwrap();
        assert_eq!(
            default_role.body.as_ref(),
            Some(&json!({ "member": "alice", "role": "member" }))
        );

        let admin_role = endpoint_for(
            &config(),
            &request(
                "organizations.addMember",
                json!({ "username": "bob", "role": "admin" }),
                Value::Null,
            ),
        )
        .unwrap();
        assert_eq!(
            admin_role.body.as_ref(),
            Some(&json!({ "member": "bob", "role": "admin" }))
        );
    }

    #[test]
    fn required_params_and_unsupported_operations_return_invalid_request() {
        let Err(missing_name) = endpoint_for(
            &config(),
            &request("databases.get", json!({ "name": " " }), Value::Null),
        ) else {
            panic!("expected missing name to fail");
        };
        assert!(matches!(missing_name, MailJniError::InvalidRequest(_)));
        assert!(missing_name.to_string().contains("name is required"));

        let Err(unsupported) = endpoint_for(
            &config(),
            &request("databases.clone", Value::Null, Value::Null),
        ) else {
            panic!("expected unsupported operation to fail");
        };
        assert!(matches!(unsupported, MailJniError::InvalidRequest(_)));
        assert!(
            unsupported
                .to_string()
                .contains("unsupported turso cloud operation")
        );
    }

    #[test]
    fn auth_header_rejects_blank_token_and_accepts_valid_token() {
        let mut headers = HeaderMap::new();
        let error = insert_auth_header(&mut headers, " ").unwrap_err();
        assert!(matches!(error, MailJniError::InvalidRequest(_)));
        assert!(headers.get(AUTHORIZATION).is_none());

        insert_auth_header(&mut headers, "secret").unwrap();
        assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer secret");
    }

    #[test]
    fn response_error_message_prefers_structured_fields() {
        assert_eq!(
            response_error_message(r#"{"error":"bad token"}"#),
            "bad token"
        );
        assert_eq!(
            response_error_message(r#"{"message":"not found"}"#),
            "not found"
        );
        assert_eq!(response_error_message("plain failure"), "plain failure");
        assert_eq!(response_error_message(r#"{"error":""}"#), r#"{"error":""}"#);
    }
}
