//! Lists mailboxes for an account configured through environment variables.

use rusted_mail::{AccountConfig, Credentials, MailEngine, ServerConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let email = std::env::var("MAIL_EMAIL")?;
    let password = std::env::var("MAIL_PASSWORD")?;
    let imap_host = std::env::var("MAIL_IMAP_HOST")?;

    let account = AccountConfig::builder(&email)
        .credentials(Credentials::password(password))
        .imap(ServerConfig::tls(imap_host, 993))
        .build()?;

    let session = MailEngine::new().connect_imap(account).await?;
    for mailbox in session.list_mailboxes().await? {
        println!("{}", mailbox.name);
    }
    session.close().await?;
    Ok(())
}
