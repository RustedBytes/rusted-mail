//! IMAP connection establishment, authentication, TLS, and compression.

use super::{
    AccountConfig, AuthSession, ClientError, Credential, Duration, MailJniError, OAuthToken,
    Password, Session, SocketAddr, TcpStream, Tls, TlsMode, Unauthenticated, debug,
    decode_custom_trust_anchors, handshake_with_connector, imap_rs, info, map_imap_error,
    refresh_oauth_access_token, resolve_runtime_host_socket_addrs, runtime_config,
    starttls_with_connector, tls_connector_with_additional_roots, warn, xoauth2_initial_response,
};

pub(super) async fn connect_imap(account: &mut AccountConfig) -> Result<AuthSession, MailJniError> {
    let timeout = Duration::from_millis(account.imap.timeout_ms);
    info!(
        imap_host = %account.imap.host,
        imap_port = account.imap.port,
        imap_tls = ?account.imap.tls,
        auth = account.credential.kind(),
        timeout_ms = account.imap.timeout_ms,
        "connecting to IMAP"
    );

    match account.credential.clone() {
        Credential::Password { secret } => connect_password_imap(account, timeout, secret).await,
        Credential::OAuth { access_token } => {
            connect_oauth_imap(account, timeout, access_token).await
        }
    }
}

async fn connect_password_imap(
    account: &AccountConfig,
    timeout: Duration,
    secret: String,
) -> Result<AuthSession, MailJniError> {
    let unauth = connect_unauthenticated(account, timeout).await?;
    let login_disabled = unauth.capabilities.login_disabled;
    match unauth
        .authenticate_plain(&account.username, &Password::new(secret.clone()))
        .await
    {
        Ok(mut auth) => {
            maybe_enable_imap_compression(&mut auth).await?;
            info!("IMAP authenticated with PLAIN");
            Ok(auth)
        }
        // RFC 3501 §6.2.3 forbids the LOGIN fallback in this case.
        Err(ClientError::CommandFailed(error)) if login_disabled => Err(MailJniError::Auth(error)),
        Err(error) if login_disabled => Err(map_imap_error(error)),
        Err(_) => connect_login_imap(account, timeout, secret).await,
    }
}

async fn connect_login_imap(
    account: &AccountConfig,
    timeout: Duration,
    secret: String,
) -> Result<AuthSession, MailJniError> {
    warn!("IMAP PLAIN authentication failed; falling back to LOGIN");
    let unauth = connect_unauthenticated(account, timeout).await?;
    let auth = unauth
        .login(&account.username, Password::new(secret))
        .await
        .map_err(map_imap_error)?;
    let mut auth = auth;
    maybe_enable_imap_compression(&mut auth).await?;
    info!("IMAP authenticated with LOGIN");
    Ok(auth)
}

async fn connect_oauth_imap(
    account: &mut AccountConfig,
    timeout: Duration,
    access_token: String,
) -> Result<AuthSession, MailJniError> {
    let unauth = connect_unauthenticated(account, timeout).await?;
    let _initial_response = xoauth2_initial_response(&account.username, &access_token)?;
    match unauth
        .authenticate_xoauth2(&account.username, &OAuthToken::new(access_token))
        .await
    {
        Ok(mut auth) => {
            maybe_enable_imap_compression(&mut auth).await?;
            info!("IMAP authenticated with XOAUTH2");
            Ok(auth)
        }
        Err(error) => refresh_and_connect_oauth_imap(account, timeout, error).await,
    }
}

async fn refresh_and_connect_oauth_imap(
    account: &mut AccountConfig,
    timeout: Duration,
    error: imap_rs::client::ClientError,
) -> Result<AuthSession, MailJniError> {
    warn!(error = %error, "IMAP XOAUTH2 authentication failed; requesting refreshed token");
    let Some(new_token) = refresh_oauth_access_token(&account.email, &account.username) else {
        return Err(map_imap_error(error));
    };
    account.credential = Credential::OAuth {
        access_token: new_token.clone(),
    };
    let unauth = connect_unauthenticated(account, timeout).await?;
    let auth = unauth
        .authenticate_xoauth2(&account.username, &OAuthToken::new(new_token))
        .await
        .map_err(map_imap_error)?;
    let mut auth = auth;
    maybe_enable_imap_compression(&mut auth).await?;
    info!("IMAP authenticated with refreshed XOAUTH2 token");
    Ok(auth)
}

async fn maybe_enable_imap_compression(auth: &mut AuthSession) -> Result<(), MailJniError> {
    if !auth.capabilities.compress_deflate {
        return Ok(());
    }
    match auth.compress_deflate().await {
        Ok(()) => {
            info!("IMAP COMPRESS=DEFLATE enabled");
            Ok(())
        }
        Err(ClientError::CommandFailed(error)) => {
            warn!(error = %error, "IMAP COMPRESS=DEFLATE rejected; continuing uncompressed");
            Ok(())
        }
        Err(error) => Err(map_imap_error(error)),
    }
}

async fn connect_unauthenticated(
    account: &AccountConfig,
    timeout: Duration,
) -> Result<Session<Unauthenticated, Tls>, MailJniError> {
    let config = runtime_config().lock().await.clone();
    let addrs = resolve_runtime_host_socket_addrs(
        &account.imap.host,
        "imap.host",
        account.imap.port,
        &config,
    )
    .await?;
    let trust_anchors = decode_custom_trust_anchors(&config)?;
    let connector = tls_connector_with_additional_roots(&trust_anchors).map_err(map_imap_error)?;
    info!(
        imap_host = %account.imap.host,
        imap_port = account.imap.port,
        resolved_addrs = addrs.len(),
        timeout_ms = timeout.as_millis(),
        "opening IMAP session"
    );
    connect_unauthenticated_to_vetted_addrs(account, addrs, timeout, connector)
        .await
        .map_err(map_imap_error)
}

async fn connect_unauthenticated_to_vetted_addrs(
    account: &AccountConfig,
    addrs: Vec<SocketAddr>,
    timeout: Duration,
    connector: tokio_rustls::TlsConnector,
) -> Result<Session<Unauthenticated, Tls>, ClientError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_error = None;
    for addr in addrs {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            last_error = Some(ClientError::Timeout);
            break;
        }
        let remaining = deadline - now;
        debug!(
            imap_host = %account.imap.host,
            %addr,
            remaining_ms = remaining.as_millis(),
            "connecting IMAP TCP"
        );
        match tokio::time::timeout(remaining, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(ClientError::Timeout);
                }
                let remaining = deadline - now;
                debug!(
                    imap_host = %account.imap.host,
                    %addr,
                    remaining_ms = remaining.as_millis(),
                    "starting IMAP TLS"
                );
                return match account.imap.tls {
                    TlsMode::Tls => {
                        handshake_with_connector(
                            connector.clone(),
                            &account.imap.host,
                            stream,
                            remaining,
                        )
                        .await
                    }
                    TlsMode::StartTls => {
                        starttls_with_connector(
                            connector.clone(),
                            &account.imap.host,
                            stream,
                            remaining,
                            remaining,
                        )
                        .await
                    }
                };
            }
            Ok(Err(error)) => {
                last_error = Some(ClientError::Io(error));
            }
            Err(_) => {
                last_error = Some(ClientError::Timeout);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| {
        ClientError::CommandFailed("imap.host did not resolve to any IP address".to_string())
    }))
}
