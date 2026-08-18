// attachments tests.

#[test]
fn message_body_lists_attachment_metadata() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Files\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nBody text\r\n--b\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n\r\nAttached notes\r\n--b--\r\n";
    let body = body_from_raw(20, raw, true);
    assert_eq!(body.attachments.len(), 1);
    assert_eq!(body.attachments[0].filename.as_deref(), Some("notes.txt"));
    assert_eq!(
        body.attachments[0].content_type.as_deref(),
        Some("text/plain")
    );
    assert_eq!(body.attachments[0].size, "Attached notes".len());
    assert!(!body.attachments[0].inline);
}

#[test]
fn attachment_from_raw_returns_base64_content() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Files\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nBody text\r\n--b\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n\r\nAttached notes\r\n--b--\r\n";
    let attachment = attachment_from_raw(20, raw, 0).unwrap();
    assert_eq!(attachment.uid, 20);
    assert_eq!(attachment.index, 0);
    assert_eq!(attachment.filename.as_deref(), Some("notes.txt"));
    assert_eq!(attachment.content_type.as_deref(), Some("text/plain"));
    assert_eq!(attachment.size, "Attached notes".len());
    assert_eq!(
        base64::prelude::BASE64_STANDARD
            .decode(attachment.base64)
            .unwrap(),
        b"Attached notes"
    );
}

#[test]
fn attachment_chunk_from_raw_pages_base64_content() {
    let raw = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Files\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nBody text\r\n--b\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\n\r\nAttached notes\r\n--b--\r\n";
    let chunk = attachment_chunk_from_raw(20, raw, 0, 3, 5).unwrap();
    assert_eq!(chunk.uid, 20);
    assert_eq!(chunk.index, 0);
    assert_eq!(chunk.offset, 3);
    assert_eq!(chunk.length, 5);
    assert_eq!(chunk.size, "Attached notes".len());
    assert!(!chunk.eof);
    assert_eq!(
        base64::prelude::BASE64_STANDARD
            .decode(chunk.base64)
            .unwrap(),
        b"ached"
    );

    let tail = attachment_chunk_from_raw(20, raw, 0, 9, 128).unwrap();
    assert_eq!(tail.offset, 9);
    assert_eq!(tail.length, 5);
    assert!(tail.eof);
    assert_eq!(
        base64::prelude::BASE64_STANDARD
            .decode(tail.base64)
            .unwrap(),
        b"notes"
    );

    let empty_tail = attachment_chunk_from_raw(20, raw, 0, 200, 128).unwrap();
    assert_eq!(empty_tail.offset, "Attached notes".len());
    assert_eq!(empty_tail.length, 0);
    assert!(empty_tail.eof);
    assert!(empty_tail.base64.is_empty());
}

#[test]
fn attachment_chunk_from_raw_rejects_zero_length() {
    let raw = b"Subject: Plain\r\n\r\nNo attachment";
    let error = attachment_chunk_from_raw(1, raw, 0, 0, 0).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
}

#[test]
fn attachment_size_limit_rejects_large_values() {
    assert!(ensure_attachment_size(10, 10).is_ok());
    let error = ensure_attachment_size(11, 10).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("maxAttachmentBytes"));
}

#[test]
fn send_attachment_limit_uses_decoded_base64_size() {
    let request = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Attachment".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: vec![Attachment {
            filename: "notes.txt".to_string(),
            content_type: "text/plain".to_string(),
            content_id: None,
            inline: false,
            base64: Some("YWJjZA==".to_string()),
            path: None,
        }],
        crypto: None,
    };
    assert!(ensure_send_attachment_limits(&request, 4).is_ok());
    let error = ensure_send_attachment_limits(&request, 3).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("maxAttachmentBytes"));
}

#[test]
fn send_attachment_limit_uses_file_size() {
    let path = std::env::temp_dir().join(format!(
        "mail-jni-attachment-{}-{}.bin",
        std::process::id(),
        "limit"
    ));
    fs::write(&path, b"12345").unwrap();

    let request = SendRequest {
        from: None,
        to: vec!["you@example.com".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: "Attachment".to_string(),
        text: Some("body".to_string()),
        html: None,
        message_id: None,
        in_reply_to: None,
        references: Vec::new(),
        priority: None,
        headers: Vec::new(),
        attachments: vec![Attachment {
            filename: "notes.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            content_id: None,
            inline: false,
            base64: None,
            path: Some(path.to_string_lossy().into_owned()),
        }],
        crypto: None,
    };

    assert!(ensure_send_attachment_limits(&request, 5).is_ok());
    let error = ensure_send_attachment_limits(&request, 4).unwrap_err();
    assert!(matches!(error, MailJniError::InvalidRequest(_)));
    assert!(error.to_string().contains("maxAttachmentBytes"));

    let _ = fs::remove_file(path);
}

#[test]
fn attachment_from_raw_returns_not_found_for_missing_index() {
    let raw = b"Subject: Plain\r\n\r\nNo attachment";
    let error = attachment_from_raw(1, raw, 0).unwrap_err();
    assert!(matches!(error, MailJniError::NotFound));
}

#[test]
fn message_body_falls_back_to_raw_for_invalid_mime() {
    let body = body_from_raw(4, b"\xFF\xFE\xFD", true);
    assert_eq!(body.uid, 4);
    assert_eq!(body.subject, None);
    assert!(!body.raw.is_empty());
}

