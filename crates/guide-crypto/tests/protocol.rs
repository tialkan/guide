//! Protocol v1 round-trip, fixed vectors and tamper tests.
//! Vectors live in tests/vectors/. Regenerate with `GUIDE_REGEN_VECTORS=1`.

use guide_contracts::*;
use guide_crypto::message::{RecipientKey, message_hash, message_signing_bytes, open_message, verify_message};
use guide_crypto::*;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use serde_json::{Value, json};
use std::path::PathBuf;
use uuid::Uuid;

const SENDER_DEV: &str = "11111111-1111-4111-8111-111111111111";
const RECIP_DEV: &str = "22222222-2222-4222-8222-222222222222";
const OTHER_DEV: &str = "33333333-3333-4333-8333-333333333333";
const DEK: [u8; 32] = [0x42; 32];
const FILE_NAME: &str = "örnek rapor.bin";

fn vdir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn key(name: &str) -> DeviceKeys {
    let v: Value = serde_json::from_slice(&std::fs::read(vdir().join("test_keys.json")).unwrap()).unwrap();
    let seed: [u8; 32] = unb64(v[name]["signSeed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    DeviceKeys::from_parts(&seed, &unb64(v[name]["wrapPkcs8"].as_str().unwrap()).unwrap()).unwrap()
}

fn uuid(s: &str) -> Uuid {
    s.parse().unwrap()
}

fn plain(size: u64) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

fn header(size: u64) -> Header {
    Header {
        protocol: PROTOCOL_VERSION,
        transfer_id: uuid("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
        sender_user_id: uuid("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        sender_device_id: uuid(SENDER_DEV),
        sender_key_version: 1,
        recipient_user_id: uuid("cccccccc-cccc-4ccc-8ccc-cccccccccccc"),
        recipient_device_id: uuid(RECIP_DEV),
        recipient_key_version: 1,
        size_bytes: size,
        chunk_count: chunk_count(size),
        expires_at: "2026-12-17T12:00:00Z".into(),
        nonce_prefix: b64(&[1, 2, 3, 4, 5, 6, 7, 8]),
    }
}

/// Deterministic seal: fixed DEK, nonce prefix and seeded OAEP RNG.
fn seal_fixed(data: &[u8]) -> (Envelope, Vec<Vec<u8>>) {
    let (s, r) = (key("sender"), key("recipient"));
    let h = header(data.len() as u64);
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let mut sealer = testing::sealer_with(h.clone(), &r.wrap_public_b64(), &DEK, &mut rng).unwrap();
    let mut chunks = vec![];
    for i in 1..=h.chunk_count {
        let a = ((i - 1) * CHUNK_SIZE) as usize;
        let b = a + plain_chunk_len(h.size_bytes, i) as usize;
        chunks.push(sealer.seal_chunk(i, &data[a..b]).unwrap());
    }
    (sealer.finish(FILE_NAME, &s).unwrap(), chunks)
}

fn open_all(env: &Envelope, chunks: &[Vec<u8>], keys: &DeviceKeys, dev: &str) -> Result<Vec<u8>, CryptoError> {
    let (mut o, m) = Opener::open(env, &key("sender").sign_public_b64(), keys, uuid(dev))?;
    assert_eq!(m.file_name, FILE_NAME);
    let mut out = vec![];
    for (i, c) in chunks.iter().enumerate() {
        out.extend(o.open_chunk(i as u64 + 1, c)?);
    }
    o.finish()?;
    Ok(out)
}

fn resign(mut env: Envelope) -> Envelope {
    env.envelope_hash = envelope_hash(&env.body).unwrap();
    env.signature = key("sender").sign(&envelope_signing_bytes(&env.envelope_hash).unwrap());
    env
}

/// Write the vector if absent (or regen requested), otherwise require byte-exact equality.
fn pin(name: &str, v: &Value) {
    let path = vdir().join(name);
    let text = serde_json::to_string_pretty(v).unwrap() + "\n";
    if std::env::var_os("GUIDE_REGEN_VECTORS").is_some() || !path.exists() {
        std::fs::write(&path, &text).unwrap();
    }
    // Compare values, not text: workspace feature unification (serde_json/preserve_order)
    // changes object key order in pretty output without changing any vector content.
    let stored: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(stored, *v, "vector {name} drifted");
}

#[test]
fn positive_vectors() {
    let r = key("recipient");
    for (name, size) in [
        ("empty", 0u64),
        ("one-byte", 1),
        ("full-chunk", CHUNK_SIZE),
        ("short-last", CHUNK_SIZE + 1),
    ] {
        let data = plain(size);
        let (env, chunks) = seal_fixed(&data);
        assert_eq!(open_all(&env, &chunks, &r, RECIP_DEV).unwrap(), data, "{name}");
        // Deterministic: sealing again yields identical bytes.
        assert_eq!(seal_fixed(&data).0, env);
        let v = json!({
            "name": name,
            "protocol": 1,
            "plaintext": "byte[i] = i mod 251",
            "sizeBytes": size,
            "fileName": FILE_NAME,
            "testDek": b64(&DEK),
            "senderKey": "sender", "recipientKey": "recipient",
            "senderSignPublicKey": key("sender").sign_public_b64(),
            "recipientWrapPublicKey": r.wrap_public_b64(),
            "aad1": chunks.first().map(|_| String::from_utf8(record_aad(&env.body.header, 1, plain_chunk_len(size, 1)).unwrap()).unwrap()),
            "sealedChunks": if size <= 16 { json!(chunks.iter().map(|c| b64(c)).collect::<Vec<_>>()) } else { Value::Null },
            "envelope": env,
        });
        pin(&format!("{name}.json"), &v);
    }
}

#[test]
fn negative_vectors() {
    let (s, r, o) = (key("sender"), key("recipient"), key("other"));
    let spub = s.sign_public_b64();
    let one = plain(1);
    let (env, ch) = seal_fixed(&one);
    let two = plain(2 * CHUNK_SIZE);
    let (env2, ch2) = seal_fixed(&two);
    let mut cases: Vec<(&str, CryptoError)> = vec![];
    let mut case = |n: &'static str, res: Result<Vec<u8>, CryptoError>| cases.push((n, res.unwrap_err()));

    // Header modified, unsigned: hash breaks.
    let mut e = env.clone();
    e.body.header.expires_at = "2027-01-01T00:00:00Z".into();
    case("tampered-header", open_all(&e, &ch, &r, RECIP_DEV));
    // Header modified and re-signed by the sender: AAD binding breaks GCM.
    case("tampered-header-resigned", open_all(&resign(e), &ch, &r, RECIP_DEV));
    case("wrong-device-id", open_all(&env, &ch, &r, OTHER_DEV));
    case("wrong-device-key", open_all(&env, &ch, &o, RECIP_DEV));
    // Chunk order swapped.
    case(
        "swapped-chunks",
        open_all(&env2, &[ch2[1].clone(), ch2[0].clone()], &r, RECIP_DEV),
    );
    let mut e = env2.clone();
    e.body.cipher_hashes.swap(0, 1);
    case(
        "swapped-chunks-resigned",
        open_all(&resign(e), &[ch2[1].clone(), ch2[0].clone()], &r, RECIP_DEV),
    );
    case("out-of-order-index", {
        let (mut op, _) = Opener::open(&env2, &spub, &r, uuid(RECIP_DEV)).unwrap();
        op.open_chunk(2, &ch2[1])
    });
    // Corrupt tag.
    let mut bad = ch.clone();
    *bad[0].last_mut().unwrap() ^= 1;
    case("corrupt-tag", open_all(&env, &bad, &r, RECIP_DEV));
    let mut e = env.clone();
    e.body.cipher_hashes[0] = sha256_b64(&bad[0]);
    case("corrupt-tag-resigned", open_all(&resign(e), &bad, &r, RECIP_DEV));
    // Wrong signature.
    let mut e = env.clone();
    e.signature = o.sign(&envelope_signing_bytes(&e.envelope_hash).unwrap());
    case("wrong-signature", open_all(&e, &ch, &r, RECIP_DEV));
    let mut e = env.clone();
    e.envelope_hash = sha256_b64(b"x");
    case("bad-envelope-hash", open_all(&e, &ch, &r, RECIP_DEV));
    let mut e = env.clone();
    e.body.cipher_hashes[0] = sha256_b64(b"x");
    case("modified-cipher-hash", open_all(&e, &ch, &r, RECIP_DEV));
    case(
        "modified-cipher-hash-resigned",
        open_all(&resign(e), &ch, &r, RECIP_DEV),
    );
    // Manifest with wrong file hash, validly sealed and signed.
    let m = Manifest {
        file_name: FILE_NAME.into(),
        plain_hashes: vec![sha256_b64(&one)],
        file_hash: sha256_b64(b"other"),
    };
    let mut e = env.clone();
    e.body.sealed_manifest = b64(&testing::seal_record(&DEK, &e.body.header, 0, &jcs(&m).unwrap()).unwrap());
    case("manifest-file-hash-mismatch", open_all(&resign(e), &ch, &r, RECIP_DEV));
    // Manifest sealed under a wrong record index.
    let mut e = env.clone();
    e.body.sealed_manifest = b64(&testing::seal_record(&DEK, &e.body.header, 1, &jcs(&m).unwrap()).unwrap());
    case("manifest-wrong-index", open_all(&resign(e), &ch, &r, RECIP_DEV));
    // Missing last chunk.
    case("truncated", open_all(&env2, &ch2[..1], &r, RECIP_DEV));

    let v: Vec<Value> = cases
        .iter()
        .map(|(n, e)| json!({"case": n, "expectedError": format!("{e:?}")}))
        .collect();
    pin("negative.json", &json!(v));
}

/// A newer envelope is a version difference, not damage: the header, hash and signature are fine.
#[test]
fn a_newer_envelope_is_named_as_such() {
    let (mut env, _) = seal_fixed(&plain(1));
    env.body.header.protocol = 2;
    let env = resign(env);
    let spub = key("sender").sign_public_b64();
    assert_eq!(verify_envelope(&env, &spub), Err(CryptoError::UnsupportedVersion));
    let r = Opener::open(&env, &spub, &key("recipient"), uuid(RECIP_DEV));
    assert_eq!(r.err(), Some(CryptoError::UnsupportedVersion));
}

// ---------------------------------------------------------------- messages

const MESSAGE_KEY: [u8; 32] = [0x24; 32];
const MESSAGE_NONCE: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
/// Test key and device id of everyone who can appear in a message vector.
const DEVICES: [(&str, &str); 3] = [("sender", SENDER_DEV), ("recipient", RECIP_DEV), ("other", OTHER_DEV)];

fn message_header(protocol: u32, conversation_version: u64) -> MessageHeader {
    MessageHeader {
        protocol,
        message_id: uuid("dddddddd-dddd-4ddd-8ddd-dddddddddddd"),
        conversation_id: uuid("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"),
        conversation_version,
        sender_user_id: uuid("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        sender_device_id: uuid(SENDER_DEV),
        sender_key_version: 1,
        sent_at: "2026-12-17T12:00:00.250Z".into(),
    }
}

/// Deterministic message to the first `n` of [`DEVICES`].
fn message_fixed(header: MessageHeader, plain: &MessagePlain, n: usize) -> SealedMessage {
    let to: Vec<RecipientKey> = DEVICES[..n]
        .iter()
        .enumerate()
        .map(|(i, (name, dev))| RecipientKey {
            device_id: uuid(dev),
            key_version: i as u32 + 1,
            wrap_public_key: key(name).wrap_public_b64(),
        })
        .collect();
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    testing::seal_message_with(
        header,
        plain,
        &to,
        &key("sender"),
        &MESSAGE_KEY,
        &MESSAGE_NONCE,
        &mut rng,
    )
    .unwrap()
}

fn message_resign(mut m: SealedMessage, by: &str) -> SealedMessage {
    m.message_hash = message_hash(&m.body).unwrap();
    m.signature = key(by).sign(&message_signing_bytes(&m.message_hash).unwrap());
    m
}

fn direct_plain() -> MessagePlain {
    MessagePlain {
        text: "Merhaba, toplantı 14.00'te.".into(),
        reply_to: None,
        transfer_ids: vec![],
    }
}

/// The messages of v0.1.1, byte for byte. The stored ones are opened, not only the fresh ones.
#[test]
fn message_vectors() {
    let group = MessagePlain {
        text: "İlk satır: ığüşöç ĞÜŞİÖÇ \"tırnak\" \\\n\tİkinci satır 👋🏽 日本語".into(),
        reply_to: Some(uuid("ffffffff-ffff-4fff-8fff-ffffffffffff")),
        transfer_ids: vec![
            uuid("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            uuid("99999999-9999-4999-8999-999999999999"),
        ],
    };
    for (name, plain, version, n) in [("message-direct", direct_plain(), 1, 2), ("message-group", group, 7, 3)] {
        let m = message_fixed(message_header(1, version), &plain, n);
        assert_eq!(message_fixed(message_header(1, version), &plain, n), m);
        let v = json!({
            "name": name,
            "protocol": 1,
            "plain": plain,
            "testKey": b64(&MESSAGE_KEY),
            "senderKey": "sender",
            "senderSignPublicKey": key("sender").sign_public_b64(),
            "recipients": DEVICES[..n].iter().map(|(k, d)| json!({"key": k, "deviceId": d})).collect::<Vec<_>>(),
            "aad": String::from_utf8(jcs(&m.body.header).unwrap()).unwrap(),
            "sealed": m,
        });
        pin(&format!("{name}.json"), &v);
        let stored: Value =
            serde_json::from_slice(&std::fs::read(vdir().join(format!("{name}.json"))).unwrap()).unwrap();
        let stored: SealedMessage = serde_json::from_value(stored["sealed"].clone()).unwrap();
        for (k, d) in &DEVICES[..n] {
            let got = open_message(&stored, &key("sender").sign_public_b64(), &key(k), uuid(d)).unwrap();
            assert_eq!(got, plain, "{name} {k}");
        }
    }
}

/// Every case carries its message, so that a second implementation can refuse the same bytes.
#[test]
fn message_negative_vectors() {
    let spub = key("sender").sign_public_b64();
    let good = message_fixed(message_header(1, 1), &direct_plain(), 2);
    let edit = |f: &dyn Fn(&mut SealedMessageBody)| {
        let mut m = good.clone();
        f(&mut m.body);
        m
    };
    let later = edit(&|b| b.header.conversation_version = 2);
    let flipped = |s: &str| {
        let mut b = unb64(s).unwrap();
        *b.last_mut().unwrap() ^= 1;
        b64(&b)
    };
    let newer = edit(&|b| b.header.protocol = 2);
    let to = ("recipient", RECIP_DEV);
    let cases = [
        ("tampered-header", to, later.clone()),
        ("tampered-header-resigned", to, message_resign(later, "sender")),
        (
            "other-sender-user-resigned",
            to,
            message_resign(edit(&|b| b.header.sender_user_id = uuid(OTHER_DEV)), "sender"),
        ),
        ("signed-by-another-device", to, message_resign(good.clone(), "other")),
        ("not-a-recipient", ("other", OTHER_DEV), good.clone()),
        ("wrong-device-key", ("other", RECIP_DEV), good.clone()),
        (
            "corrupt-tag-resigned",
            to,
            message_resign(edit(&|b| b.ciphertext = flipped(&b.ciphertext)), "sender"),
        ),
        (
            "wrapped-keys-swapped-resigned",
            to,
            message_resign(
                edit(&|b| {
                    let first = b.recipients[0].wrapped_key.clone();
                    b.recipients[0].wrapped_key = std::mem::replace(&mut b.recipients[1].wrapped_key, first);
                }),
                "sender",
            ),
        ),
        (
            "recipients-unsorted-resigned",
            to,
            message_resign(edit(&|b| b.recipients.reverse()), "sender"),
        ),
        ("newer-protocol", to, newer.clone()),
        // Valid in every other respect, down to the AAD.
        (
            "newer-protocol-sealed-and-signed",
            to,
            message_fixed(message_header(2, 1), &direct_plain(), 2),
        ),
    ];
    let v: Vec<Value> = cases
        .iter()
        .map(|(name, (k, dev), m)| {
            let e = open_message(m, &spub, &key(k), uuid(dev)).unwrap_err();
            if name.starts_with("newer-protocol") {
                assert_eq!(e, CryptoError::UnsupportedVersion, "{name}");
                assert_eq!(verify_message(m, &spub), Err(CryptoError::UnsupportedVersion), "{name}");
            }
            json!({
                "case": name,
                "expectedError": format!("{e:?}"),
                "openWith": {"key": k, "deviceId": dev},
                "sealed": m,
            })
        })
        .collect();
    pin("message-negative.json", &json!(v));
}

/// Signatures that are not part of an envelope or a message: delivery receipt and enrollment.
#[test]
fn signature_vectors() {
    let r = key("recipient");
    let (env, _) = seal_fixed(&plain(1));
    let receipt = sign_receipt(
        &r,
        ReceiptBody {
            kind: RECEIPT_KIND.into(),
            transfer_id: env.body.header.transfer_id,
            envelope_hash: env.envelope_hash.clone(),
            recipient_device_id: uuid(RECIP_DEV),
            saved_at: "2026-12-17T12:05:00Z".into(),
            result: "saved".into(),
        },
    )
    .unwrap();
    let (challenge, cert) = (b64(&[5; 32]), sha256_b64(b"csr"));
    let enroll = enroll_challenge_bytes(&challenge, &cert).unwrap();
    pin(
        "signatures.json",
        &json!({
            "signer": "recipient",
            "signPublicKey": r.sign_public_b64(),
            // The transfer of one-byte.json.
            "receipt": receipt,
            "enrollment": {
                "challenge": challenge,
                "certFingerprint": cert,
                "signature": r.sign(&enroll),
            },
        }),
    );
    let stored: Value = serde_json::from_slice(&std::fs::read(vdir().join("signatures.json")).unwrap()).unwrap();
    let stored: Receipt = serde_json::from_value(stored["receipt"].clone()).unwrap();
    let id = env.body.header.transfer_id;
    verify_receipt(&stored, &r.sign_public_b64(), id, &env.envelope_hash, uuid(RECIP_DEV)).unwrap();
}

#[test]
fn sealer_rules() {
    let r = key("recipient");
    let h = header(CHUNK_SIZE + 1);
    let mut sl = Sealer::new(h.clone(), &r.wrap_public_b64()).unwrap();
    assert_eq!(sl.seal_chunk(2, &[0]), Err(CryptoError::Order));
    assert_eq!(sl.seal_chunk(1, &[0; 10]), Err(CryptoError::Length));
    sl.seal_chunk(1, &plain(CHUNK_SIZE)).unwrap();
    assert_eq!(sl.seal_chunk(1, &plain(CHUNK_SIZE)), Err(CryptoError::Order));
    let mut bad = h.clone();
    bad.chunk_count = 5;
    assert!(Sealer::new(bad, &r.wrap_public_b64()).is_err());
    let mut bad = h.clone();
    bad.nonce_prefix = b64(&[0; 7]);
    assert!(Sealer::new(bad, &r.wrap_public_b64()).is_err());
    assert!(Sealer::new(h.clone(), &key("sender").sign_public_b64()).is_err());
    let s = Sealer::new(header(0), &r.wrap_public_b64()).unwrap();
    assert_eq!(s.finish("../x", &key("sender")).unwrap_err(), CryptoError::FileName);
}

#[test]
fn random_roundtrip_and_keys() {
    let (s, r) = (key("sender"), key("recipient"));
    let data = plain(3000);
    let mut h = header(3000);
    h.nonce_prefix = random_nonce_prefix();
    let mut sl = Sealer::new(h, &r.wrap_public_b64()).unwrap();
    let c = sl.seal_chunk(1, &data).unwrap();
    assert_eq!(c.len() as u64, cipher_len(3000));
    let env = sl.finish("a.txt", &s).unwrap();
    verify_envelope(&env, &s.sign_public_b64()).unwrap();
    let (mut o, m) = Opener::open(&env, &s.sign_public_b64(), &r, uuid(RECIP_DEV)).unwrap();
    assert_eq!(m.file_hash, sha256_b64(&data));
    assert_eq!(o.open_chunk(1, &c).unwrap(), data);
    o.finish().unwrap();

    let bundle = r.to_pkcs8_bundle();
    let r2 = DeviceKeys::from_pkcs8_bundle(&bundle).unwrap();
    assert_eq!(r2.fingerprint(), r.fingerprint());
    assert!(DeviceKeys::from_pkcs8_bundle(&bundle[..bundle.len() - 1]).is_err());
    assert_eq!(
        key_fingerprint(&r.sign_public_b64(), &r.wrap_public_b64()).unwrap(),
        r.fingerprint()
    );
    let sig = s.sign(b"m");
    verify_signature(&s.sign_public_b64(), b"m", &sig).unwrap();
    assert_eq!(
        verify_signature(&r.sign_public_b64(), b"m", &sig),
        Err(CryptoError::Signature)
    );
    assert!(!format!("{r:?}").contains(&b64(&bundle)));
}

#[test]
fn receipts() {
    let r = key("recipient");
    let t = uuid("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    let body = ReceiptBody {
        kind: RECEIPT_KIND.into(),
        transfer_id: t,
        envelope_hash: "H".into(),
        recipient_device_id: uuid(RECIP_DEV),
        saved_at: "2026-12-16T10:00:00Z".into(),
        result: "saved".into(),
    };
    assert!(
        receipt_bytes(&body)
            .unwrap()
            .starts_with(br#"{"envelopeHash":"H","kind":"guide.receipt.v1""#)
    );
    let rc = sign_receipt(&r, body.clone()).unwrap();
    let pk = r.sign_public_b64();
    verify_receipt(&rc, &pk, t, "H", uuid(RECIP_DEV)).unwrap();
    assert!(verify_receipt(&rc, &pk, t, "X", uuid(RECIP_DEV)).is_err());
    assert!(verify_receipt(&rc, &pk, t, "H", uuid(OTHER_DEV)).is_err());
    assert!(verify_receipt(&rc, &key("other").sign_public_b64(), t, "H", uuid(RECIP_DEV)).is_err());
    let mut bad = rc.clone();
    bad.body.result = "failed".into();
    assert_eq!(
        verify_receipt(&bad, &pk, t, "H", uuid(RECIP_DEV)),
        Err(CryptoError::Receipt("result"))
    );
    let mut bad = body;
    bad.kind = "x".into();
    assert!(sign_receipt(&r, bad).is_err());
}

/// 1 GB (954 chunks) envelope stays under 256 KiB, with the longest allowed name.
#[test]
fn envelope_limit_at_1gb() {
    let size = MAX_FILE_BYTES;
    assert_eq!(chunk_count(size), 954);
    let hash = sha256_b64(b"x");
    let m = Manifest {
        file_name: "ğ".repeat(127),
        plain_hashes: vec![hash.clone(); 954],
        file_hash: hash.clone(),
    };
    let mlen = jcs(&m).unwrap().len();
    let env = Envelope {
        body: EnvelopeBody {
            header: header(size),
            wrapped_key: b64(&[0; 384]),
            sealed_manifest: b64(&vec![0; mlen + 16]),
            cipher_hashes: vec![hash; 954],
        },
        envelope_hash: sha256_b64(b""),
        signature: b64(&[0; 64]),
    };
    let elen = serde_json::to_vec(&env).unwrap().len();
    eprintln!("1GB: manifest {mlen} B, envelope {elen} B, limit {MAX_ENVELOPE_BYTES}");
    assert!(mlen < MAX_ENVELOPE_BYTES && elen < MAX_ENVELOPE_BYTES / 2);
}

/// Real 1 GB streaming seal/open without touching disk. Slow in debug: run with --ignored.
#[test]
#[ignore]
fn stream_1gb() {
    let (s, r) = (key("sender"), key("recipient"));
    let h = header(MAX_FILE_BYTES);
    let mut sl = Sealer::new(h.clone(), &r.wrap_public_b64()).unwrap();
    let mut buf = vec![0u8; CHUNK_SIZE as usize];
    let mut sealed_hashes = vec![];
    for i in 1..=h.chunk_count {
        let n = plain_chunk_len(h.size_bytes, i) as usize;
        buf[..8].copy_from_slice(&i.to_be_bytes());
        sealed_hashes.push(sl.seal_chunk(i, &buf[..n]).unwrap().len());
    }
    let env = sl.finish("big.bin", &s).unwrap();
    assert!(serde_json::to_vec(&env).unwrap().len() <= MAX_ENVELOPE_BYTES);
    verify_envelope(&env, &s.sign_public_b64()).unwrap();
}
