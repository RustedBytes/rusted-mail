use rusted_mail::{BodyOptions, Credentials, MailEngine, Pop3AccountConfig, Pop3ServerConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let account = Pop3AccountConfig::builder("alice@example.com")
        .credentials(Credentials::password("application-password"))
        .server(Pop3ServerConfig::tls("pop.example.com", 995))
        .build()?;

    let session = MailEngine::new().connect_pop3(account).await?;
    let status = session.status().await?;
    println!("{} messages", status.message_count);

    for info in session.list().await? {
        let message = session
            .retrieve(info.sequence_number, BodyOptions::default())
            .await?;
        println!("{}: {:?}", info.sequence_number, message.body.subject);
    }

    session.close().await?;
    Ok(())
}
