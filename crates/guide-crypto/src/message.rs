//! End-to-end sealed messages (ADR 0003), protocol `guide.message.v1`.
//!
//! One random 32-byte key per message, wrapped with RSA-OAEP(SHA-256) to every
//! recipient device. Content is AES-256-GCM with a random 12-byte nonce and
//! AAD = UTF8(JCS(header)). The sender signs UTF8(JCS({kind, messageHash})).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use guide_contracts::{
    MAX_MESSAGE_PLAIN_BYTES, MAX_SEALED_MESSAGE_BYTES, MESSAGE_KIND, MessageHeader, MessagePlain, MessageRecipient,
    PROTOCOL_VERSION, SealedMessage, SealedMessageBody,
};
use rsa::Oaep;
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    CryptoError, DEK_LEN, DeviceKeys, Result, b64, jcs, parse_wrap_pub, random_bytes, sha256_b64, sys_rng, unb64,
    unb64_fixed, verify_signature,
};

/// A recipient device's public wrap key as published in the directory.
#[derive(Debug, Clone)]
pub struct RecipientKey {
    pub device_id: Uuid,
    pub key_version: u32,
    pub wrap_public_key: String,
}

/// UTF8(JCS({kind:"guide.message.v1",messageHash})).
pub fn message_signing_bytes(message_hash: &str) -> Result<Vec<u8>> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Signed<'a> {
        kind: &'a str,
        message_hash: &'a str,
    }
    jcs(&Signed {
        kind: MESSAGE_KIND,
        message_hash,
    })
}

pub fn message_hash(body: &SealedMessageBody) -> Result<String> {
    Ok(sha256_b64(&jcs(body)?))
}

fn validate_plain(plain: &MessagePlain) -> Result<Vec<u8>> {
    if plain.text.trim().is_empty() && plain.transfer_ids.is_empty() {
        return Err(CryptoError::Shape("empty message"));
    }
    if plain.text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(CryptoError::Shape("control characters"));
    }
    let bytes = jcs(plain)?;
    if bytes.len() > MAX_MESSAGE_PLAIN_BYTES {
        return Err(CryptoError::TooLarge);
    }
    Ok(bytes)
}

/// Seal `plain` for every device in `recipients` (must include the sender's own device
/// if the sender wants to read its history). Recipients are sorted by device id.
pub fn seal_message(
    header: MessageHeader,
    plain: &MessagePlain,
    recipients: &[RecipientKey],
    keys: &DeviceKeys,
) -> Result<SealedMessage> {
    if header.protocol != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    let mut key = Zeroizing::new([0u8; DEK_LEN]);
    random_bytes(&mut key[..])?;
    let mut nonce = [0u8; 12];
    random_bytes(&mut nonce)?;
    seal_with(header, plain, recipients, keys, &key, &nonce, &mut sys_rng())
}

/// [`seal_message`] with a caller-chosen key, nonce and RNG (fixed vectors; `testing`).
pub(crate) fn seal_with<R: rsa::rand_core::TryCryptoRng + ?Sized>(
    header: MessageHeader,
    plain: &MessagePlain,
    recipients: &[RecipientKey],
    keys: &DeviceKeys,
    key: &[u8; DEK_LEN],
    nonce: &[u8; 12],
    rng: &mut R,
) -> Result<SealedMessage> {
    if recipients.is_empty() {
        return Err(CryptoError::Shape("no recipients"));
    }
    let plain_bytes = Zeroizing::new(validate_plain(plain)?);

    let mut sorted: Vec<&RecipientKey> = recipients.iter().collect();
    sorted.sort_by_key(|r| r.device_id);
    sorted.dedup_by_key(|r| r.device_id);
    let mut wraps = Vec::with_capacity(sorted.len());
    for r in sorted {
        let pk = parse_wrap_pub(&r.wrap_public_key)?;
        let wrapped = pk
            .encrypt(rng, Oaep::<Sha256>::new(), key)
            .map_err(|_| CryptoError::Encrypt)?;
        wraps.push(MessageRecipient {
            device_id: r.device_id,
            key_version: r.key_version,
            wrapped_key: b64(&wrapped),
        });
    }

    let aad = jcs(&header)?;
    let aead = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Key)?;
    let n: Nonce<_> = (*nonce).into();
    let ciphertext = aead
        .encrypt(
            &n,
            Payload {
                msg: &plain_bytes,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)?;

    let body = SealedMessageBody {
        header,
        recipients: wraps,
        nonce: b64(nonce),
        ciphertext: b64(&ciphertext),
    };
    let hash = message_hash(&body)?;
    let signature = keys.sign(&message_signing_bytes(&hash)?);
    let sealed = SealedMessage {
        body,
        message_hash: hash,
        signature,
    };
    check_size(&sealed)?;
    Ok(sealed)
}

fn check_size(m: &SealedMessage) -> Result<()> {
    let len = serde_json::to_vec(m).map_err(|_| CryptoError::Json)?.len();
    if len > MAX_SEALED_MESSAGE_BYTES {
        Err(CryptoError::TooLarge)
    } else {
        Ok(())
    }
}

/// Structural + signature check usable by the edge (no private key needed).
/// The caller must also check the sender device, conversation membership/version and
/// that the recipient set equals the conversation's active devices.
pub fn verify_message(m: &SealedMessage, sender_sign_pub_b64: &str) -> Result<()> {
    check_size(m)?;
    // Before hash and signature: what a newer version signs is not known here.
    if m.body.header.protocol != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    if message_hash(&m.body)? != m.message_hash {
        return Err(CryptoError::EnvelopeHash);
    }
    verify_signature(
        sender_sign_pub_b64,
        &message_signing_bytes(&m.message_hash)?,
        &m.signature,
    )?;
    unb64_fixed::<12>(&m.body.nonce).map_err(|_| CryptoError::Shape("nonce"))?;
    if m.body.recipients.is_empty() {
        return Err(CryptoError::Shape("no recipients"));
    }
    if m.body.recipients.windows(2).any(|w| w[0].device_id >= w[1].device_id) {
        return Err(CryptoError::Shape("recipients not sorted/unique"));
    }
    if unb64(&m.body.ciphertext)?.len() < 16 {
        return Err(CryptoError::Length);
    }
    Ok(())
}

/// Verify and decrypt for `my_device`.
pub fn open_message(
    m: &SealedMessage,
    sender_sign_pub_b64: &str,
    keys: &DeviceKeys,
    my_device: Uuid,
) -> Result<MessagePlain> {
    verify_message(m, sender_sign_pub_b64)?;
    let entry = m
        .body
        .recipients
        .iter()
        .find(|r| r.device_id == my_device)
        .ok_or(CryptoError::WrongRecipient)?;
    let key = keys.unwrap_dek(&unb64(&entry.wrapped_key)?)?;
    let nonce: [u8; 12] = unb64_fixed(&m.body.nonce)?;
    let aad = jcs(&m.body.header)?;
    let aead = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| CryptoError::Key)?;
    let n: Nonce<_> = nonce.into();
    let plain = Zeroizing::new(
        aead.decrypt(
            &n,
            Payload {
                msg: &unb64(&m.body.ciphertext)?,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)?,
    );
    let parsed: MessagePlain = serde_json::from_slice(&plain).map_err(|_| CryptoError::Shape("plain json"))?;
    if jcs(&parsed)?.as_slice() != plain.as_slice() {
        return Err(CryptoError::Shape("plain not canonical"));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(sender: &DeviceKeys, dev: Uuid) -> MessageHeader {
        let _ = sender;
        MessageHeader {
            protocol: PROTOCOL_VERSION,
            message_id: Uuid::new_v4(),
            conversation_id: Uuid::new_v4(),
            conversation_version: 1,
            sender_user_id: Uuid::new_v4(),
            sender_device_id: dev,
            sender_key_version: 1,
            sent_at: "2026-12-16T12:00:00Z".into(),
        }
    }

    fn rk(id: Uuid, k: &DeviceKeys) -> RecipientKey {
        RecipientKey {
            device_id: id,
            key_version: 1,
            wrap_public_key: k.wrap_public_b64(),
        }
    }

    #[test]
    fn group_roundtrip_and_tamper() {
        let (a, b, c) = (DeviceKeys::generate(), DeviceKeys::generate(), DeviceKeys::generate());
        let (ia, ib, ic) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let plain = MessagePlain {
            text: "Merhaba ekip, şifreli 👋".into(),
            reply_to: None,
            transfer_ids: vec![],
        };
        let m = seal_message(header(&a, ia), &plain, &[rk(ib, &b), rk(ia, &a), rk(ib, &b)], &a).unwrap();
        assert_eq!(m.body.recipients.len(), 2, "deduplicated");
        assert_eq!(open_message(&m, &a.sign_public_b64(), &b, ib).unwrap(), plain);
        assert_eq!(open_message(&m, &a.sign_public_b64(), &a, ia).unwrap(), plain);
        assert_eq!(
            open_message(&m, &a.sign_public_b64(), &c, ic),
            Err(CryptoError::WrongRecipient)
        );
        // wrong sender key
        assert_eq!(
            open_message(&m, &b.sign_public_b64(), &b, ib),
            Err(CryptoError::Signature)
        );
        // tampered header → hash mismatch
        let mut t = m.clone();
        t.body.header.conversation_version = 2;
        assert_eq!(verify_message(&t, &a.sign_public_b64()), Err(CryptoError::EnvelopeHash));
        // tampered header re-hashed and re-signed by attacker key → signature fails
        t.message_hash = message_hash(&t.body).unwrap();
        t.signature = c.sign(&message_signing_bytes(&t.message_hash).unwrap());
        assert_eq!(verify_message(&t, &a.sign_public_b64()), Err(CryptoError::Signature));
        // a recipient (b) cannot forge as sender a, and AAD binds header: re-signing with a's key
        // but swapping ciphertext under a changed header fails decryption
        let mut t2 = m.clone();
        t2.body.header.sent_at = "2026-12-17T00:00:00Z".into();
        t2.message_hash = message_hash(&t2.body).unwrap();
        t2.signature = a.sign(&message_signing_bytes(&t2.message_hash).unwrap());
        assert_eq!(
            open_message(&t2, &a.sign_public_b64(), &b, ib),
            Err(CryptoError::Decrypt)
        );
    }

    #[test]
    fn rejects_empty_and_oversize() {
        let a = DeviceKeys::generate();
        let ia = Uuid::new_v4();
        let empty = MessagePlain {
            text: "  ".into(),
            reply_to: None,
            transfer_ids: vec![],
        };
        assert!(seal_message(header(&a, ia), &empty, &[rk(ia, &a)], &a).is_err());
        let big = MessagePlain {
            text: "x".repeat(MAX_MESSAGE_PLAIN_BYTES),
            reply_to: None,
            transfer_ids: vec![],
        };
        assert_eq!(
            seal_message(header(&a, ia), &big, &[rk(ia, &a)], &a),
            Err(CryptoError::TooLarge)
        );
        assert!(
            seal_message(
                header(&a, ia),
                &MessagePlain {
                    text: "a".into(),
                    reply_to: None,
                    transfer_ids: vec![]
                },
                &[],
                &a
            )
            .is_err()
        );
    }
}
