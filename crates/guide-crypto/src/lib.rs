//! GUIDE cryptographic protocol, version 1 (A3).
//!
//! Envelope, chunk sealing, signatures, receipts and the audit hash chain.
//! No algorithm is implemented here: AES-256-GCM (`aes-gcm`), RSA-OAEP
//! (`rsa`), Ed25519 (`ed25519-dalek`), SHA-256 (`sha2`) and RFC 8785 JCS
//! (`serde_json_canonicalizer`) come from maintained RustCrypto/serde crates.
//! The wire format is specified in `docs/crypto/protocol.md`.
//!
//! Error messages never contain key material, DEKs or plaintext.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use guide_contracts::{
    ENVELOPE_KIND, Envelope, EnvelopeBody, Header, MAX_ENVELOPE_BYTES, MAX_FILE_BYTES, Manifest, PROTOCOL_VERSION,
    RECEIPT_KIND, Receipt, ReceiptBody, TAG_LEN, chunk_count, plain_chunk_len,
};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts as _;
use rsa::{Oaep, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub use zeroize;

pub mod message;

/// Kind string for the enrollment challenge signature.
pub const ENROLL_KIND: &str = "guide.enroll.v1";
/// RSA wrap key size in bits.
pub const WRAP_KEY_BITS: usize = 3072;
/// Nonce prefix length in bytes.
pub const NONCE_PREFIX_LEN: usize = 8;
/// DEK length in bytes (AES-256).
pub const DEK_LEN: usize = 32;
/// Maximum UTF-8 length of a file name.
pub const MAX_FILE_NAME_BYTES: usize = 255;
/// Required `result` value in a successful receipt.
pub const RECEIPT_RESULT_SAVED: &str = "saved";

const BUNDLE_VERSION: u8 = 1;

/// Errors. Messages are fixed strings and never carry secrets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid base64url")]
    Base64,
    #[error("json/canonicalization failed")]
    Json,
    #[error("invalid key")]
    Key,
    #[error("signature verification failed")]
    Signature,
    #[error("envelope hash mismatch")]
    EnvelopeHash,
    /// Made by another protocol version: this says nothing about whether the content is intact.
    #[error("unsupported protocol version")]
    UnsupportedVersion,
    #[error("invalid header: {0}")]
    Header(&'static str),
    #[error("envelope too large")]
    TooLarge,
    #[error("envelope shape invalid: {0}")]
    Shape(&'static str),
    #[error("wrong recipient device")]
    WrongRecipient,
    #[error("key unwrap failed")]
    Unwrap,
    #[error("authenticated decryption failed")]
    Decrypt,
    #[error("encryption failed")]
    Encrypt,
    #[error("chunk out of order")]
    Order,
    #[error("chunk length mismatch")]
    Length,
    #[error("cipher hash mismatch")]
    CipherHash,
    #[error("plain hash mismatch")]
    PlainHash,
    #[error("manifest invalid: {0}")]
    Manifest(&'static str),
    #[error("transfer incomplete")]
    Incomplete,
    #[error("file hash mismatch")]
    FileHash,
    #[error("unsafe file name")]
    FileName,
    #[error("receipt invalid: {0}")]
    Receipt(&'static str),
    #[error("random generator failed")]
    Rng,
}

type Result<T> = std::result::Result<T, CryptoError>;

// ---------------------------------------------------------------- encoding

/// Unpadded base64url.
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict unpadded base64url decode (padding and non-canonical trailing bits rejected).
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| CryptoError::Base64)
}

fn unb64_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    unb64(s)?.try_into().map_err(|_| CryptoError::Base64)
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn sha256_b64(bytes: &[u8]) -> String {
    b64(&sha256(bytes))
}

/// RFC 8785 canonical JSON, UTF-8 bytes.
pub fn jcs<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).map_err(|_| CryptoError::Json)
}

fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| CryptoError::Rng)
}

fn sys_rng() -> rsa::rand_core::UnwrapErr<getrandom::SysRng> {
    rsa::rand_core::UnwrapErr(getrandom::SysRng)
}

/// Fresh random 8-byte nonce prefix, base64url (for `Header::nonce_prefix`).
pub fn random_nonce_prefix() -> String {
    let mut p = [0u8; NONCE_PREFIX_LEN];
    random_bytes(&mut p).expect("OS RNG unavailable");
    b64(&p)
}

// ---------------------------------------------------------------- keys

/// Device keys: Ed25519 signing key and a separate RSA-3072 wrap key.
pub struct DeviceKeys {
    sign: SigningKey,
    wrap: RsaPrivateKey,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKeys")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl DeviceKeys {
    /// Generate fresh keys from the OS RNG. RSA-3072 generation is slow in debug builds.
    pub fn generate() -> Self {
        let mut rng = sys_rng();
        let sign = SigningKey::generate(&mut rng);
        let wrap = RsaPrivateKey::new(&mut rng, WRAP_KEY_BITS).expect("RSA key generation");
        Self { sign, wrap }
    }

    /// Build from an Ed25519 seed and an RSA PKCS#8 DER key (used for fixed test keys).
    pub fn from_parts(sign_seed: &[u8; 32], wrap_pkcs8_der: &[u8]) -> Result<Self> {
        let wrap = RsaPrivateKey::from_pkcs8_der(wrap_pkcs8_der).map_err(|_| CryptoError::Key)?;
        if wrap.size() * 8 != WRAP_KEY_BITS {
            return Err(CryptoError::Key);
        }
        Ok(Self {
            sign: SigningKey::from_bytes(sign_seed),
            wrap,
        })
    }

    /// Private key bundle: `0x01 || u32be(len) || ed25519 PKCS#8 || u32be(len) || rsa PKCS#8`.
    /// Store only in the OS-protected key store.
    pub fn to_pkcs8_bundle(&self) -> Zeroizing<Vec<u8>> {
        let s = ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_der(&self.sign).expect("ed25519 pkcs8");
        let w = self.wrap.to_pkcs8_der().expect("rsa pkcs8");
        let (s, w) = (s.as_bytes(), w.as_bytes());
        let mut out = Zeroizing::new(Vec::with_capacity(9 + s.len() + w.len()));
        out.push(BUNDLE_VERSION);
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s);
        out.extend_from_slice(&(w.len() as u32).to_be_bytes());
        out.extend_from_slice(w);
        out
    }

    pub fn from_pkcs8_bundle(bundle: &[u8]) -> Result<Self> {
        fn take<'a>(b: &mut &'a [u8]) -> Result<&'a [u8]> {
            if b.len() < 4 {
                return Err(CryptoError::Key);
            }
            let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
            let rest = &b[4..];
            if rest.len() < n {
                return Err(CryptoError::Key);
            }
            let (v, r) = rest.split_at(n);
            *b = r;
            Ok(v)
        }
        let (&ver, mut rest) = bundle.split_first().ok_or(CryptoError::Key)?;
        if ver != BUNDLE_VERSION {
            return Err(CryptoError::Key);
        }
        let s = take(&mut rest)?;
        let w = take(&mut rest)?;
        if !rest.is_empty() {
            return Err(CryptoError::Key);
        }
        let sign =
            <SigningKey as ed25519_dalek::pkcs8::DecodePrivateKey>::from_pkcs8_der(s).map_err(|_| CryptoError::Key)?;
        let wrap = RsaPrivateKey::from_pkcs8_der(w).map_err(|_| CryptoError::Key)?;
        if wrap.size() * 8 != WRAP_KEY_BITS {
            return Err(CryptoError::Key);
        }
        Ok(Self { sign, wrap })
    }

    /// Ed25519 public key (32 bytes), base64url.
    pub fn sign_public_b64(&self) -> String {
        b64(self.sign.verifying_key().as_bytes())
    }

    /// RSA public key, SPKI DER, base64url.
    pub fn wrap_public_b64(&self) -> String {
        let der = self.wrap.to_public_key().to_public_key_der().expect("spki");
        b64(der.as_bytes())
    }

    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.sign_public_b64(), &self.wrap_public_b64()).expect("own keys valid")
    }

    /// Ed25519 signature over `msg`, base64url.
    pub fn sign(&self, msg: &[u8]) -> String {
        b64(&self.sign.sign(msg).to_bytes())
    }

    fn unwrap_dek(&self, wrapped: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>> {
        let mut rng = sys_rng();
        let mut v = self
            .wrap
            .decrypt_blinded(&mut rng, Oaep::<Sha256>::new(), wrapped)
            .map_err(|_| CryptoError::Unwrap)?;
        let out = if v.len() == DEK_LEN {
            let mut k = Zeroizing::new([0u8; DEK_LEN]);
            k.copy_from_slice(&v);
            Ok(k)
        } else {
            Err(CryptoError::Unwrap)
        };
        v.zeroize();
        out
    }
}

fn parse_sign_pub(sign_pub_b64: &str) -> Result<VerifyingKey> {
    let b: [u8; 32] = unb64_fixed(sign_pub_b64).map_err(|_| CryptoError::Key)?;
    VerifyingKey::from_bytes(&b).map_err(|_| CryptoError::Key)
}

/// Parse an RSA SPKI DER (base64url) wrap key; must be exactly 3072 bits.
pub fn parse_wrap_pub(wrap_pub_b64: &str) -> Result<RsaPublicKey> {
    let der = unb64(wrap_pub_b64).map_err(|_| CryptoError::Key)?;
    let k = RsaPublicKey::from_public_key_der(&der).map_err(|_| CryptoError::Key)?;
    if k.size() * 8 != WRAP_KEY_BITS {
        return Err(CryptoError::Key);
    }
    Ok(k)
}

/// base64url SHA-256(sign_pub_raw32 || wrap_pub_spki_der). Both keys are validated.
pub fn key_fingerprint(sign_pub_b64: &str, wrap_pub_b64: &str) -> Result<String> {
    parse_sign_pub(sign_pub_b64)?;
    parse_wrap_pub(wrap_pub_b64)?;
    let mut h = Sha256::new();
    h.update(unb64(sign_pub_b64)?);
    h.update(unb64(wrap_pub_b64)?);
    Ok(b64(&h.finalize()))
}

/// Strict Ed25519 verification (`verify_strict`: rejects small-order keys / malleable sigs).
pub fn verify_signature(sign_pub_b64: &str, msg: &[u8], sig_b64: &str) -> Result<()> {
    let vk = parse_sign_pub(sign_pub_b64)?;
    let sig: [u8; 64] = unb64_fixed(sig_b64).map_err(|_| CryptoError::Signature)?;
    vk.verify_strict(msg, &Signature::from_bytes(&sig))
        .map_err(|_| CryptoError::Signature)
}

// ---------------------------------------------------------------- envelope

pub fn envelope_hash(body: &EnvelopeBody) -> Result<String> {
    Ok(sha256_b64(&jcs(body)?))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnvelopeSig<'a> {
    kind: &'a str,
    envelope_hash: &'a str,
}

/// UTF8(JCS({kind:"guide.envelope.v1",envelopeHash})).
pub fn envelope_signing_bytes(envelope_hash: &str) -> Result<Vec<u8>> {
    jcs(&EnvelopeSig {
        kind: ENVELOPE_KIND,
        envelope_hash,
    })
}

/// Structural header checks shared by sender and verifier.
pub fn validate_header(h: &Header) -> Result<()> {
    if h.protocol != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    if h.size_bytes > MAX_FILE_BYTES {
        return Err(CryptoError::Header("size"));
    }
    if h.chunk_count != chunk_count(h.size_bytes) {
        return Err(CryptoError::Header("chunkCount"));
    }
    unb64_fixed::<NONCE_PREFIX_LEN>(&h.nonce_prefix).map_err(|_| CryptoError::Header("noncePrefix"))?;
    if h.sender_device_id == h.recipient_device_id {
        return Err(CryptoError::Header("same device"));
    }
    Ok(())
}

/// Verify an envelope: size limit, header shape, hash list shape, envelope hash and signature.
/// Does NOT check recipient, key versions or expiry against server state (caller's job).
pub fn verify_envelope(env: &Envelope, sender_sign_pub_b64: &str) -> Result<()> {
    let ser = serde_json::to_vec(env).map_err(|_| CryptoError::Json)?;
    if ser.len() > MAX_ENVELOPE_BYTES || jcs(env)?.len() > MAX_ENVELOPE_BYTES {
        return Err(CryptoError::TooLarge);
    }
    let b = &env.body;
    validate_header(&b.header)?;
    if b.cipher_hashes.len() as u64 != b.header.chunk_count {
        return Err(CryptoError::Shape("cipherHashes length"));
    }
    for h in &b.cipher_hashes {
        unb64_fixed::<32>(h).map_err(|_| CryptoError::Shape("cipherHashes item"))?;
    }
    let wk = unb64(&b.wrapped_key).map_err(|_| CryptoError::Shape("wrappedKey"))?;
    if wk.len() != WRAP_KEY_BITS / 8 {
        return Err(CryptoError::Shape("wrappedKey"));
    }
    let sm = unb64(&b.sealed_manifest).map_err(|_| CryptoError::Shape("sealedManifest"))?;
    if (sm.len() as u64) <= TAG_LEN {
        return Err(CryptoError::Shape("sealedManifest"));
    }
    if envelope_hash(b)? != env.envelope_hash {
        return Err(CryptoError::EnvelopeHash);
    }
    verify_signature(
        sender_sign_pub_b64,
        &envelope_signing_bytes(&env.envelope_hash)?,
        &env.signature,
    )
}

// ---------------------------------------------------------------- AEAD records

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Aad<'a> {
    header: &'a Header,
    index: u64,
    plain_length: u64,
}

/// UTF8(JCS({header,index,plainLength})).
pub fn record_aad(header: &Header, index: u64, plain_length: u64) -> Result<Vec<u8>> {
    jcs(&Aad {
        header,
        index,
        plain_length,
    })
}

/// 12-byte nonce = 8-byte prefix || u32 big-endian index.
pub fn record_nonce(prefix: &[u8; NONCE_PREFIX_LEN], index: u64) -> Result<[u8; 12]> {
    let i = u32::try_from(index).map_err(|_| CryptoError::Order)?;
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(prefix);
    n[8..].copy_from_slice(&i.to_be_bytes());
    Ok(n)
}

/// Sealed length of a plain chunk (ciphertext || 16-byte tag).
pub fn cipher_len(plain_len: u64) -> u64 {
    plain_len + TAG_LEN
}

struct RecordKey {
    aead: Aes256Gcm,
    prefix: [u8; NONCE_PREFIX_LEN],
}

impl RecordKey {
    fn new(dek: &[u8; DEK_LEN], header: &Header) -> Result<Self> {
        let prefix = unb64_fixed(&header.nonce_prefix).map_err(|_| CryptoError::Header("noncePrefix"))?;
        let aead = Aes256Gcm::new_from_slice(dek).map_err(|_| CryptoError::Key)?;
        Ok(Self { aead, prefix })
    }
    fn seal(&self, header: &Header, index: u64, plain: &[u8]) -> Result<Vec<u8>> {
        let aad = record_aad(header, index, plain.len() as u64)?;
        let nonce: Nonce<_> = record_nonce(&self.prefix, index)?.into();
        self.aead
            .encrypt(&nonce, Payload { msg: plain, aad: &aad })
            .map_err(|_| CryptoError::Encrypt)
    }
    fn open(&self, header: &Header, index: u64, sealed: &[u8]) -> Result<Vec<u8>> {
        let plain_len = (sealed.len() as u64).checked_sub(TAG_LEN).ok_or(CryptoError::Length)?;
        let aad = record_aad(header, index, plain_len)?;
        let nonce: Nonce<_> = record_nonce(&self.prefix, index)?.into();
        self.aead
            .decrypt(&nonce, Payload { msg: sealed, aad: &aad })
            .map_err(|_| CryptoError::Decrypt)
    }
}

// ---------------------------------------------------------------- sender

/// Sender side: single pass, bounded buffers. Chunks must be sealed in order 1..=n.
pub struct Sealer {
    header: Header,
    key: RecordKey,
    wrapped_key: Vec<u8>,
    next: u64,
    plain_hashes: Vec<String>,
    cipher_hashes: Vec<String>,
    file_hasher: Sha256,
}

impl Sealer {
    /// Fresh random DEK, wrapped to the recipient's RSA-3072 key.
    pub fn new(header: Header, recipient_wrap_pub_b64: &str) -> Result<Self> {
        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        random_bytes(&mut dek[..])?;
        Self::with_dek(header, recipient_wrap_pub_b64, &dek, &mut sys_rng())
    }

    fn with_dek<R: rsa::rand_core::TryCryptoRng + ?Sized>(
        header: Header,
        recipient_wrap_pub_b64: &str,
        dek: &[u8; DEK_LEN],
        rng: &mut R,
    ) -> Result<Self> {
        validate_header(&header)?;
        let pk = parse_wrap_pub(recipient_wrap_pub_b64)?;
        let wrapped_key = pk
            .encrypt(rng, Oaep::<Sha256>::new(), dek)
            .map_err(|_| CryptoError::Encrypt)?;
        let key = RecordKey::new(dek, &header)?;
        let n = header.chunk_count as usize;
        Ok(Self {
            header,
            key,
            wrapped_key,
            next: 1,
            plain_hashes: Vec::with_capacity(n),
            cipher_hashes: Vec::with_capacity(n),
            file_hasher: Sha256::new(),
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Seal chunk `index` (1-based). Returns ciphertext||tag. Each index exactly once, in order.
    pub fn seal_chunk(&mut self, index: u64, plain: &[u8]) -> Result<Vec<u8>> {
        if index != self.next || index > self.header.chunk_count {
            return Err(CryptoError::Order);
        }
        if plain.len() as u64 != plain_chunk_len(self.header.size_bytes, index) {
            return Err(CryptoError::Length);
        }
        let sealed = self.key.seal(&self.header, index, plain)?;
        self.plain_hashes.push(sha256_b64(plain));
        self.cipher_hashes.push(sha256_b64(&sealed));
        self.file_hasher.update(plain);
        self.next += 1;
        Ok(sealed)
    }

    /// Seal the manifest as record 0 and return the signed envelope.
    pub fn finish(self, file_name: &str, keys: &DeviceKeys) -> Result<Envelope> {
        if self.next != self.header.chunk_count + 1 {
            return Err(CryptoError::Incomplete);
        }
        let manifest = Manifest {
            file_name: safe_file_name(file_name)?,
            plain_hashes: self.plain_hashes,
            file_hash: b64(&self.file_hasher.finalize()),
        };
        let mjcs = Zeroizing::new(jcs(&manifest)?);
        if mjcs.len() > MAX_ENVELOPE_BYTES {
            return Err(CryptoError::TooLarge);
        }
        let sealed_manifest = self.key.seal(&self.header, 0, &mjcs)?;
        let body = EnvelopeBody {
            header: self.header,
            wrapped_key: b64(&self.wrapped_key),
            sealed_manifest: b64(&sealed_manifest),
            cipher_hashes: self.cipher_hashes,
        };
        let envelope_hash = envelope_hash(&body)?;
        let signature = keys.sign(&envelope_signing_bytes(&envelope_hash)?);
        let env = Envelope {
            body,
            envelope_hash,
            signature,
        };
        if serde_json::to_vec(&env).map_err(|_| CryptoError::Json)?.len() > MAX_ENVELOPE_BYTES {
            return Err(CryptoError::TooLarge);
        }
        Ok(env)
    }
}

// ---------------------------------------------------------------- recipient

/// Recipient side. Chunks must be opened in order 1..=n (streaming file hash).
pub struct Opener {
    header: Header,
    key: RecordKey,
    cipher_hashes: Vec<String>,
    plain_hashes: Vec<String>,
    file_hash: String,
    next: u64,
    total: u64,
    file_hasher: Sha256,
}

impl Opener {
    /// Verify the envelope, check the recipient device, unwrap the DEK and open the manifest.
    /// Expiry and key versions must be checked by the caller against its own clock/directory.
    pub fn open(
        env: &Envelope,
        sender_sign_pub_b64: &str,
        keys: &DeviceKeys,
        expected_recipient_device: Uuid,
    ) -> Result<(Self, Manifest)> {
        verify_envelope(env, sender_sign_pub_b64)?;
        let header = env.body.header.clone();
        if header.recipient_device_id != expected_recipient_device {
            return Err(CryptoError::WrongRecipient);
        }
        let dek = keys.unwrap_dek(&unb64(&env.body.wrapped_key)?)?;
        let key = RecordKey::new(&dek, &header)?;
        let mplain = Zeroizing::new(key.open(&header, 0, &unb64(&env.body.sealed_manifest)?)?);
        let manifest: Manifest = serde_json::from_slice(&mplain).map_err(|_| CryptoError::Manifest("json"))?;
        if jcs(&manifest)?.as_slice() != mplain.as_slice() {
            return Err(CryptoError::Manifest("not canonical"));
        }
        if manifest.plain_hashes.len() as u64 != header.chunk_count {
            return Err(CryptoError::Manifest("plainHashes length"));
        }
        for h in manifest.plain_hashes.iter().chain(std::iter::once(&manifest.file_hash)) {
            unb64_fixed::<32>(h).map_err(|_| CryptoError::Manifest("hash"))?;
        }
        if safe_file_name(&manifest.file_name)? != manifest.file_name {
            return Err(CryptoError::FileName);
        }
        let me = Self {
            header,
            key,
            cipher_hashes: env.body.cipher_hashes.clone(),
            plain_hashes: manifest.plain_hashes.clone(),
            file_hash: manifest.file_hash.clone(),
            next: 1,
            total: 0,
            file_hasher: Sha256::new(),
        };
        Ok((me, manifest))
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Verify and open chunk `index`: order, length, cipher hash, GCM tag, plain hash.
    pub fn open_chunk(&mut self, index: u64, sealed: &[u8]) -> Result<Vec<u8>> {
        if index != self.next || index > self.header.chunk_count {
            return Err(CryptoError::Order);
        }
        let i = (index - 1) as usize;
        if sealed.len() as u64 != cipher_len(plain_chunk_len(self.header.size_bytes, index)) {
            return Err(CryptoError::Length);
        }
        if sha256_b64(sealed) != self.cipher_hashes[i] {
            return Err(CryptoError::CipherHash);
        }
        let plain = self.key.open(&self.header, index, sealed)?;
        if sha256_b64(&plain) != self.plain_hashes[i] {
            return Err(CryptoError::PlainHash);
        }
        self.file_hasher.update(&plain);
        self.total += plain.len() as u64;
        self.next += 1;
        Ok(plain)
    }

    /// All chunks seen, total size and whole-file hash match.
    pub fn finish(self) -> Result<()> {
        if self.next != self.header.chunk_count + 1 || self.total != self.header.size_bytes {
            return Err(CryptoError::Incomplete);
        }
        if b64(&self.file_hasher.finalize()) != self.file_hash {
            return Err(CryptoError::FileHash);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- receipts, enroll, audit

pub fn receipt_bytes(body: &ReceiptBody) -> Result<Vec<u8>> {
    jcs(body)
}

pub fn sign_receipt(keys: &DeviceKeys, body: ReceiptBody) -> Result<Receipt> {
    if body.kind != RECEIPT_KIND {
        return Err(CryptoError::Receipt("kind"));
    }
    let signature = keys.sign(&receipt_bytes(&body)?);
    Ok(Receipt { body, signature })
}

pub fn verify_receipt(
    r: &Receipt,
    recipient_sign_pub_b64: &str,
    expected_transfer: Uuid,
    expected_envelope_hash: &str,
    expected_device: Uuid,
) -> Result<()> {
    let b = &r.body;
    if b.kind != RECEIPT_KIND {
        return Err(CryptoError::Receipt("kind"));
    }
    if b.result != RECEIPT_RESULT_SAVED {
        return Err(CryptoError::Receipt("result"));
    }
    if b.transfer_id != expected_transfer {
        return Err(CryptoError::Receipt("transferId"));
    }
    if b.envelope_hash != expected_envelope_hash {
        return Err(CryptoError::Receipt("envelopeHash"));
    }
    if b.recipient_device_id != expected_device {
        return Err(CryptoError::Receipt("recipientDeviceId"));
    }
    verify_signature(recipient_sign_pub_b64, &receipt_bytes(b)?, &r.signature)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollSig<'a> {
    kind: &'a str,
    challenge: &'a str,
    cert_fingerprint: &'a str,
}

/// UTF8(JCS({kind:"guide.enroll.v1",challenge,certFingerprint})).
pub fn enroll_challenge_bytes(challenge: &str, cert_fingerprint: &str) -> Result<Vec<u8>> {
    jcs(&EnrollSig {
        kind: ENROLL_KIND,
        challenge,
        cert_fingerprint,
    })
}

/// h_n = SHA-256(h_{n-1} || UTF8(JCS(event_n))); h_0 = [0; 32].
pub fn audit_next_hash(prev: &[u8; 32], event: &serde_json::Value) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(jcs(event)?);
    Ok(h.finalize().into())
}

// ---------------------------------------------------------------- file names

/// Validate a base file name for saving. Returns it unchanged if safe.
/// Rejects: empty, > 255 UTF-8 bytes, `.`/`..`, path separators, drive/ADS `:`,
/// Windows-invalid `<>"|?*`, control characters, trailing dot/space, and
/// Windows reserved device names (CON, PRN, AUX, NUL, COM0-9, LPT0-9, also
/// with any extension and superscript digits). Unicode is otherwise allowed.
pub fn safe_file_name(name: &str) -> Result<String> {
    if name.is_empty() || name.len() > MAX_FILE_NAME_BYTES || name == "." || name == ".." {
        return Err(CryptoError::FileName);
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*' | '\u{0}'))
    {
        return Err(CryptoError::FileName);
    }
    if name.ends_with('.') || name.ends_with(' ') || name.starts_with(' ') {
        return Err(CryptoError::FileName);
    }
    // Bidi overrides can disguise extensions.
    if name
        .chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(CryptoError::FileName);
    }
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.chars().count() == 4
            && stem
                .chars()
                .nth(3)
                .is_some_and(|c| c.is_ascii_digit() || matches!(c, '¹' | '²' | '³')));
    if reserved {
        return Err(CryptoError::FileName);
    }
    Ok(name.to_owned())
}

// ---------------------------------------------------------------- testing hooks

/// Deterministic hooks for fixed test vectors. Never use in production:
/// fixed DEKs and seeded RNGs destroy confidentiality.
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// Sealer with a caller-chosen DEK and RNG (for RSA-OAEP padding).
    pub fn sealer_with<R: rsa::rand_core::TryCryptoRng + ?Sized>(
        header: Header,
        recipient_wrap_pub_b64: &str,
        dek: &[u8; DEK_LEN],
        rng: &mut R,
    ) -> Result<Sealer> {
        Sealer::with_dek(header, recipient_wrap_pub_b64, dek, rng)
    }

    /// Raw AEAD seal of an arbitrary record (for building negative vectors).
    pub fn seal_record(dek: &[u8; DEK_LEN], header: &Header, index: u64, plain: &[u8]) -> Result<Vec<u8>> {
        RecordKey::new(dek, header)?.seal(header, index, plain)
    }

    /// Message sealed with a caller-chosen key, nonce and RNG. The protocol number is not checked,
    /// so that messages of other versions can be built.
    pub fn seal_message_with<R: rsa::rand_core::TryCryptoRng + ?Sized>(
        header: guide_contracts::MessageHeader,
        plain: &guide_contracts::MessagePlain,
        recipients: &[message::RecipientKey],
        keys: &DeviceKeys,
        key: &[u8; DEK_LEN],
        nonce: &[u8; 12],
        rng: &mut R,
    ) -> Result<guide_contracts::SealedMessage> {
        message::seal_with(header, plain, recipients, keys, key, nonce, rng)
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn nonce_layout() {
        let n = record_nonce(&[1, 2, 3, 4, 5, 6, 7, 8], 0x0102_0304).unwrap();
        assert_eq!(n, [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4]);
        assert!(record_nonce(&[0; 8], u64::from(u32::MAX) + 1).is_err());
    }

    #[test]
    fn b64_strict() {
        assert_eq!(b64(&[0xfb, 0xff]), "-_8");
        assert!(unb64("-_8=").is_err());
        assert!(unb64("-_9").is_err(), "non-canonical trailing bits");
    }

    #[test]
    fn jcs_sorts_keys() {
        let v = serde_json::json!({"b":1,"a":"ğ","c":[2,1]});
        assert_eq!(jcs(&v).unwrap(), "{\"a\":\"ğ\",\"b\":1,\"c\":[2,1]}".as_bytes());
        assert_eq!(
            envelope_signing_bytes("X").unwrap(),
            br#"{"envelopeHash":"X","kind":"guide.envelope.v1"}"#
        );
        assert_eq!(
            enroll_challenge_bytes("c", "f").unwrap(),
            br#"{"certFingerprint":"f","challenge":"c","kind":"guide.enroll.v1"}"#
        );
    }

    #[test]
    fn audit_chain() {
        let e = serde_json::json!({"seq":1,"type":"x"});
        let h1 = audit_next_hash(&[0; 32], &e).unwrap();
        let mut buf = vec![0u8; 32];
        buf.extend_from_slice(br#"{"seq":1,"type":"x"}"#);
        assert_eq!(h1, sha256(&buf));
    }

    #[test]
    fn file_names() {
        for ok in [
            "rapor.pdf",
            "Çağrı ödevi.docx",
            "a",
            "..a",
            "COM10.txt",
            "console.log",
            "日本語.txt",
        ] {
            assert_eq!(safe_file_name(ok).as_deref(), Ok(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "..\\x",
            "c:x",
            "CON",
            "con.txt",
            "Nul",
            "COM1",
            "lpt9.doc",
            "COM¹",
            "a\u{0}",
            "a\nb",
            "a\u{7f}",
            "x.",
            "x ",
            "a?b",
            "a*",
            "evil\u{202E}fdp.exe",
        ] {
            assert!(safe_file_name(bad).is_err(), "{bad:?}");
        }
        assert!(safe_file_name(&"a".repeat(256)).is_err());
        assert!(safe_file_name(&"ğ".repeat(127)).is_ok()); // 254 bytes
    }
}
