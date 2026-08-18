//! Message-size and outbound attachment runtime policy.

use super::{MailJniError, Path, RuntimeConfig, SendRequest, ensure_send_attachment_limits};

pub(super) fn ensure_message_size(size: usize, config: &RuntimeConfig) -> Result<(), MailJniError> {
    if let Some(max_message_bytes) = config.effective_max_message_bytes()
        && size > max_message_bytes
    {
        return Err(MailJniError::InvalidRequest(format!(
            "message size {size} exceeds maxMessageBytes {max_message_bytes}"
        )));
    }
    Ok(())
}

pub(super) fn prepare_send_request_runtime_policy(
    mut request: SendRequest,
    config: &RuntimeConfig,
) -> Result<SendRequest, MailJniError> {
    let has_attachment_paths = request
        .attachments
        .iter()
        .any(|attachment| attachment.path.is_some());
    if config.sending.allow_attachment_paths == Some(false) && has_attachment_paths {
        return Err(MailJniError::InvalidRequest(
            "attachment paths are disabled by runtime config".to_string(),
        ));
    }
    if has_attachment_paths && let Some(root) = config.sending.attachment_root.as_deref() {
        let root = Path::new(root)
            .canonicalize()
            .map_err(|error| MailJniError::InvalidRequest(error.to_string()))?;
        if !root.is_dir() {
            return Err(MailJniError::InvalidRequest(
                "sending.attachmentRoot must be a directory".to_string(),
            ));
        }
        for attachment in &mut request.attachments {
            let Some(path) = attachment.path.as_deref() else {
                continue;
            };
            let path = Path::new(path)
                .canonicalize()
                .map_err(|error| MailJniError::InvalidRequest(error.to_string()))?;
            if !path.starts_with(&root) {
                return Err(MailJniError::InvalidRequest(
                    "attachment path is outside sending.attachmentRoot".to_string(),
                ));
            }
            attachment.path = Some(
                path.to_str()
                    .ok_or_else(|| {
                        MailJniError::InvalidRequest(
                            "attachment path must be valid UTF-8 after canonicalization"
                                .to_string(),
                        )
                    })?
                    .to_string(),
            );
        }
    }
    ensure_send_attachment_limits(&request, config.effective_max_attachment_bytes())?;
    Ok(request)
}
