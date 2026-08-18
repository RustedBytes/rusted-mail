use std::sync::{Arc, Mutex};

use tracing::debug;

pub type OAuthTokenProvider = Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

static OAUTH_TOKEN_PROVIDER: std::sync::LazyLock<Mutex<Option<OAuthTokenProvider>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));

pub fn set_oauth_token_provider(provider: Option<OAuthTokenProvider>) {
    let Ok(mut slot) = OAUTH_TOKEN_PROVIDER.lock() else {
        return;
    };
    *slot = provider;
}

pub fn refresh_oauth_access_token(email: &str, username: &str) -> Option<String> {
    let provider = {
        let Ok(slot) = OAUTH_TOKEN_PROVIDER.lock() else {
            return None;
        };
        slot.clone()
    };

    let Some(provider) = provider else {
        debug!("OAuth token refresh requested without app provider");
        return None;
    };

    provider(email, username).filter(|token| !token.is_empty())
}
