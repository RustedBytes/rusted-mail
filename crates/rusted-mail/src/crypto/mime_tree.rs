//! Locates protected MIME entities in the parse tree used for display.
//!
//! Verification must look at the same parts a reader sees. Everything here
//! therefore works on `mail_parser` part ranges instead of scanning headers
//! for boundaries, which can disagree with the rendered structure.

use mail_parser::{Message, MessageParser, MessagePart, MimeHeaders, PartType};

/// A signed entity together with how much of the message it protects.
pub(super) struct SignedEntity {
    pub(super) signed_content: Vec<u8>,
    pub(super) signature: Vec<u8>,
    /// Whether the signed entity is the whole message body. Anything else in
    /// the message is unprotected and may have been added by someone else.
    pub(super) covers_message: bool,
}

pub(super) fn parse(raw: &[u8]) -> Option<Message<'_>> {
    MessageParser::default().parse(raw)
}

/// Finds the first `multipart/signed` entity using one of `protocols`.
///
/// RFC 1847 and RFC 3156 section 5 require exactly two parts, the second one
/// labelled with the signature protocol. Other shapes are not verified: extra
/// or relabelled parts would be displayed without being signed.
pub(super) fn detached_signature(
    raw: &[u8],
    message: &Message<'_>,
    protocols: &[&str],
) -> Option<SignedEntity> {
    message.parts.iter().enumerate().find_map(|(index, part)| {
        let [content, signature] =
            protected_children(message, part, "multipart/signed", protocols)?;
        if !protocols.contains(&media_type(signature).as_str()) {
            return None;
        }
        Some(SignedEntity {
            signed_content: raw
                .get(content.offset_header as usize..content.offset_end as usize)?
                .to_vec(),
            signature: signature.contents().to_vec(),
            covers_message: index == 0,
        })
    })
}

/// Finds the first `multipart/encrypted` entity and returns its ciphertext.
#[cfg(feature = "crypto-openpgp")]
pub(super) fn encrypted_payload(message: &Message<'_>, protocol: &str) -> Option<Vec<u8>> {
    message.parts.iter().find_map(|part| {
        let [_, payload] = protected_children(message, part, "multipart/encrypted", &[protocol])?;
        Some(payload.contents().to_vec())
    })
}

/// Finds the first `application/pkcs7-mime` part with one of `smime_types`.
/// The flag tells whether that part is the whole message body.
#[cfg(feature = "crypto-smime")]
pub(super) fn pkcs7_mime(message: &Message<'_>, smime_types: &[&str]) -> Option<(Vec<u8>, bool)> {
    message.parts.iter().enumerate().find_map(|(index, part)| {
        let is_pkcs7 = matches!(
            media_type(part).as_str(),
            "application/pkcs7-mime" | "application/x-pkcs7-mime"
        );
        (is_pkcs7 && attribute_is(part, "smime-type", smime_types))
            .then(|| (part.contents().to_vec(), index == 0))
    })
}

fn protected_children<'m, 'x>(
    message: &'m Message<'x>,
    part: &MessagePart<'x>,
    container: &str,
    protocols: &[&str],
) -> Option<[&'m MessagePart<'x>; 2]> {
    if media_type(part) != container || !attribute_is(part, "protocol", protocols) {
        return None;
    }
    let PartType::Multipart(children) = &part.body else {
        return None;
    };
    let [first, second] = children.as_slice() else {
        return None;
    };
    Some([
        message.parts.get(*first as usize)?,
        message.parts.get(*second as usize)?,
    ])
}

fn media_type(part: &MessagePart<'_>) -> String {
    part.content_type()
        .map(|value| {
            format!("{}/{}", value.ctype(), value.subtype().unwrap_or_default())
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

fn attribute_is(part: &MessagePart<'_>, name: &str, expected: &[&str]) -> bool {
    part.content_type()
        .and_then(|value| value.attribute(name))
        .is_some_and(|value| {
            expected
                .iter()
                .any(|expected| value.eq_ignore_ascii_case(expected))
        })
}
