//! GUIDE local laboratory PKI and rustls TLS 1.3 configuration.
//!
//! The CA private key lives in its own file (mode 0600) and is never part of the edge
//! data directory. Certificate fingerprints are `base64url(SHA-256(DER))` without padding.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, NameConstraints, RevocationReason, RevokedCertParams, SerialNumber,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName as TlsName, RootCertStore, ServerConfig, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, UnixTime};
use sha2::{Digest, Sha256};
use std::sync::RwLock;
use time::{Duration, OffsetDateTime};

pub const DEFAULT_SERVER_NAMES: &[&str] = &["guide.test", "localhost", "127.0.0.1"];
pub const CA_DAYS: i64 = 3650;
pub const SERVER_DAYS: i64 = 397;
pub const DEVICE_DAYS: i64 = 365;
/// ADR 0005: an issuing (intermediate) CA lives at most one year.
pub const INTERMEDIATE_MAX_DAYS: i64 = 365;
/// ADR 0005: certificates signed on the edge by the issuing CA live 90 days.
pub const ISSUED_DEVICE_DAYS: i64 = 90;
/// Lifetime of a published CRL (it is re-issued on every revocation and at start).
pub const CRL_DAYS: i64 = 7;

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("TLS configuration failed: {0}")]
    Tls(#[from] rustls::Error),
    #[error("client verifier: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),
    #[error("PEM parse failed: {0}")]
    Pem(#[from] rustls_pki_types::pem::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(&'static str),
}

pub type Result<T> = std::result::Result<T, PkiError>;

/// The process-independent crypto provider (ring), so configs work without a global default.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// `base64url(SHA-256(der))`, unpadded.
pub fn fingerprint(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

/// Fingerprint of the first certificate in a PEM bundle.
pub fn fingerprint_pem(cert_pem: &str) -> Result<String> {
    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes())?;
    Ok(fingerprint(&der))
}

/// A certificate authority held in memory (certificate + private key PEM).
pub struct Ca {
    pub cert_pem: String,
    key_pem: String,
}

/// Paths of a CA on disk.
pub struct CaPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl CaPaths {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            cert: dir.join("ca.crt"),
            key: dir.join("ca.key"),
        }
    }
}

impl Ca {
    /// Create a new self-signed lab CA.
    pub fn generate(common_name: &str) -> Result<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = name(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        validity(&mut params, CA_DAYS);
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }

    pub fn from_pem(cert_pem: String, key_pem: String) -> Self {
        Self { cert_pem, key_pem }
    }

    pub fn load(paths: &CaPaths) -> Result<Self> {
        Ok(Self {
            cert_pem: fs::read_to_string(&paths.cert)?,
            key_pem: fs::read_to_string(&paths.key)?,
        })
    }

    /// Write `ca.crt` (0644) and `ca.key` (0600). Refuses to overwrite an existing key.
    pub fn save(&self, paths: &CaPaths) -> Result<()> {
        if paths.key.exists() {
            return Err(PkiError::Invalid("CA key already exists; refusing to overwrite"));
        }
        write_file(&paths.cert, self.cert_pem.as_bytes(), 0o644)?;
        write_file(&paths.key, self.key_pem.as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<String> {
        fingerprint_pem(&self.cert_pem)
    }

    /// Issue a server certificate with the given DNS names / IP addresses. Returns (cert, key) PEM.
    pub fn issue_server(&self, names: &[&str]) -> Result<(String, String)> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())?;
        params.distinguished_name = name(names.first().copied().unwrap_or("guide-edge"));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        validity(&mut params, SERVER_DAYS);
        let cert = params.signed_by(&key, &self.issuer()?)?;
        Ok((cert.pem(), key.serialize_pem()))
    }

    /// Sign a device CSR. Only the CSR's public key is used; name, usage and lifetime come from
    /// the CA so a client cannot request server or CA capabilities.
    pub fn sign_device_csr(&self, csr_pem: &str, device_label: &str) -> Result<String> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = name(device_label);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        validity(&mut params, DEVICE_DAYS);
        let cert = params.signed_by(&csr.public_key, &self.issuer()?)?;
        Ok(cert.pem())
    }

    fn issuer(&self) -> Result<Issuer<'static, KeyPair>> {
        let key = KeyPair::from_pem(&self.key_pem)?;
        Ok(Issuer::from_ca_cert_pem(&self.cert_pem, key)?)
    }
}

impl Ca {
    /// Create the offline root CA (`pki:init --root`). pathLen 1: it may sign one level of
    /// issuing CA, which itself cannot sign further CAs.
    pub fn generate_root(common_name: &str) -> Result<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        params.distinguished_name = name(common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        validity(&mut params, CA_DAYS);
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }

    /// Issue the constrained edge issuing CA (ADR 0005): pathLen 0, DNS name constraints limited
    /// to `domains`, keyCertSign + cRLSign, EKU clientAuth only (so chains through it can never
    /// authenticate a TLS server), at most [`INTERMEDIATE_MAX_DAYS`]. The issue date and the key's
    /// digest are appended to `common_name`: verifiers match a CRL to certificates by issuer name,
    /// so a successor with the same name would invalidate every certificate of this CA.
    pub fn issue_intermediate(&self, common_name: &str, domains: &[&str], days: i64) -> Result<IssuingCa> {
        if !(1..=INTERMEDIATE_MAX_DAYS).contains(&days) {
            return Err(PkiError::Invalid("issuing CA lifetime must be 1..=365 days"));
        }
        if domains.is_empty() || domains.iter().any(|d| d.trim().is_empty()) {
            return Err(PkiError::Invalid("issuing CA needs at least one permitted domain"));
        }
        let root = cert_info(&certs(&self.cert_pem)?[0])?;
        if !root.is_ca || root.path_len == Some(0) {
            return Err(PkiError::Invalid(
                "the signing CA has pathLen 0; create the root with `pki:init --root`",
            ));
        }
        let key = KeyPair::generate()?;
        let digest = Sha256::digest(rcgen::PublicKeyData::subject_public_key_info(&key));
        let today = OffsetDateTime::now_utc().date();
        let mut params = CertificateParams::default();
        params.distinguished_name = name(&format!("{common_name} {today} {}", hex_encode(&digest[..4])));
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: domains
                .iter()
                .map(|d| GeneralSubtree::DnsName(d.trim().to_string()))
                .collect(),
            excluded_subtrees: Vec::new(),
        });
        validity(&mut params, days);
        let cert = params.signed_by(&key, &self.issuer()?)?;
        let cert_pem = cert.pem();
        Ok(IssuingCa {
            chain_pem: format!("{cert_pem}{}", self.cert_pem),
            cert_pem,
            key_pem: key.serialize_pem(),
        })
    }
}

/// The edge's issuing CA: certificate, chain up to the root, and key (ADR 0005).
pub struct IssuingCa {
    /// The issuing CA certificate alone.
    pub cert_pem: String,
    /// Issuing CA certificate followed by the root (what clients receive as `chainPem`).
    pub chain_pem: String,
    key_pem: String,
}

/// A certificate signed by the issuing CA.
#[derive(Debug, Clone)]
pub struct IssuedCert {
    pub cert_pem: String,
    pub fingerprint: String,
    /// Lower-case hex of the serial number (for the CRL).
    pub serial_hex: String,
    /// Unix seconds.
    pub not_after: i64,
}

impl IssuingCa {
    pub fn from_pem(chain_pem: String, key_pem: String) -> Result<Self> {
        let certs = certs(&chain_pem)?;
        let cert_pem = pem_cert(&certs[0]);
        // The key must belong to the first certificate.
        let key = KeyPair::from_pem(&key_pem)?;
        let (_, parsed) =
            x509_parser::parse_x509_certificate(&certs[0]).map_err(|_| PkiError::Invalid("unparsable certificate"))?;
        if parsed.public_key().raw != rcgen::PublicKeyData::subject_public_key_info(&key).as_slice() {
            return Err(PkiError::Invalid("issuing CA key does not match its certificate"));
        }
        let info = cert_info(&certs[0])?;
        if !info.is_ca || info.path_len != Some(0) {
            return Err(PkiError::Invalid("issuing CA must be a CA with pathLenConstraint=0"));
        }
        Ok(Self {
            cert_pem,
            chain_pem,
            key_pem,
        })
    }

    /// Load the chain file (`GUIDE_ISSUING_CA_CERT`) and the key (`GUIDE_ISSUING_CA_KEY`). Any read
    /// error is returned; nothing is ever regenerated here.
    pub fn load(cert: &Path, key: &Path) -> Result<Self> {
        Self::from_pem(fs::read_to_string(cert)?, fs::read_to_string(key)?)
    }

    /// Write the chain (0644) and the key (0600). Refuses to overwrite an existing key.
    pub fn save(&self, cert: &Path, key: &Path) -> Result<()> {
        if key.exists() {
            return Err(PkiError::Invalid(
                "issuing CA key already exists; refusing to overwrite",
            ));
        }
        write_file(cert, self.chain_pem.as_bytes(), 0o644)?;
        write_file(key, self.key_pem.as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<String> {
        fingerprint_pem(&self.cert_pem)
    }

    /// Unix seconds.
    pub fn not_after(&self) -> Result<i64> {
        Ok(self.info()?.not_after)
    }

    pub fn info(&self) -> Result<CertInfo> {
        cert_info_pem(&self.cert_pem)
    }

    /// Certificates above the issuing CA (the root), as trust anchors for the edge verifier.
    pub fn root_pem(&self) -> Result<String> {
        Ok(certs(&self.chain_pem)?.iter().skip(1).map(pem_cert).collect())
    }

    /// Sign a device CSR (ADR 0005 step 8). The CSR signature and key type are checked; the
    /// subject is set by the edge (CN = device id); usage is clientAuth only; 90 days, but never
    /// longer than the issuing CA itself, whose end breaks the chain.
    pub fn sign_device_csr(&self, csr_pem: &str, device_id: &str) -> Result<IssuedCert> {
        let csr = parse_device_csr(csr_pem)?;
        let ca_end = OffsetDateTime::from_unix_timestamp(self.not_after()?)
            .map_err(|_| PkiError::Invalid("issuing CA has no usable end date"))?;
        if ca_end <= OffsetDateTime::now_utc() {
            return Err(PkiError::Invalid("the issuing CA has expired"));
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = name(device_id);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.is_ca = IsCa::ExplicitNoCa;
        validity(&mut params, ISSUED_DEVICE_DAYS);
        params.not_after = params.not_after.min(ca_end);
        let cert = params.signed_by(&csr.public_key, &self.issuer()?)?;
        let info = cert_info(cert.der())?;
        Ok(IssuedCert {
            cert_pem: cert.pem(),
            fingerprint: fingerprint(cert.der()),
            serial_hex: info.serial_hex,
            not_after: info.not_after,
        })
    }

    /// A CRL signed by the issuing CA. `revoked` holds (serial hex, revocation time in Unix seconds).
    pub fn crl(&self, revoked: &[(String, i64)], crl_number: u64) -> Result<String> {
        let now = OffsetDateTime::now_utc();
        let mut entries = Vec::new();
        for (serial, at) in revoked {
            let bytes = hex_decode(serial).ok_or(PkiError::Invalid("bad serial"))?;
            entries.push(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&bytes),
                revocation_time: OffsetDateTime::from_unix_timestamp(*at).unwrap_or(now),
                reason_code: Some(RevocationReason::CessationOfOperation),
                invalidity_date: None,
            });
        }
        let params = CertificateRevocationListParams {
            this_update: now - Duration::minutes(5),
            next_update: now + Duration::days(CRL_DAYS),
            crl_number: SerialNumber::from(crl_number.max(1)),
            issuing_distribution_point: None,
            revoked_certs: entries,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        Ok(params.signed_by(&self.issuer()?)?.pem()?)
    }

    fn issuer(&self) -> Result<Issuer<'static, KeyPair>> {
        let key = KeyPair::from_pem(&self.key_pem)?;
        Ok(Issuer::from_ca_cert_pem(&self.cert_pem, key)?)
    }
}

/// `base64url(SHA-256(CSR DER))`: what the enrollment proof binds instead of a TLS certificate.
pub fn csr_fingerprint(csr_pem: &str) -> Result<String> {
    let der = rustls_pki_types::CertificateSigningRequestDer::from_pem_slice(csr_pem.as_bytes())?;
    Ok(fingerprint(der.as_ref()))
}

/// Parse a device CSR, verifying its self-signature and restricting the key type to ECDSA
/// P-256/P-384 or Ed25519 (what rustls clients and the device keychains support).
pub fn parse_device_csr(csr_pem: &str) -> Result<CertificateSigningRequestParams> {
    if csr_pem.len() > 16 * 1024 {
        return Err(PkiError::Invalid("CSR too large"));
    }
    let csr = CertificateSigningRequestParams::from_pem(csr_pem)?;
    let alg = csr.public_key.algorithm();
    let allowed = [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
        &rcgen::PKCS_ED25519,
    ];
    if !allowed.contains(&alg) {
        return Err(PkiError::Invalid("unsupported CSR key type"));
    }
    Ok(csr)
}

/// Facts read back from a DER certificate.
#[derive(Debug, Clone)]
pub struct CertInfo {
    pub serial_hex: String,
    /// Unix seconds, like `not_after`.
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub path_len: Option<u32>,
}

pub fn cert_info(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| PkiError::Invalid("unparsable certificate"))?;
    let bc = cert.basic_constraints().ok().flatten().map(|e| e.value.clone());
    Ok(CertInfo {
        serial_hex: hex_encode(cert.raw_serial()),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        is_ca: bc.as_ref().is_some_and(|b| b.ca),
        path_len: bc.and_then(|b| b.path_len_constraint),
    })
}

/// Until when a presented chain (leaf first) is good, Unix seconds: the earliest end of the leaf and
/// the CAs sent with it. A root sent along does not count, since a trust anchor's end is not checked.
pub fn chain_end(chain: &[CertificateDer<'_>]) -> Option<i64> {
    let (leaf, above) = chain.split_first()?;
    let above = above.iter().filter_map(|der| {
        let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
        (cert.issuer().as_raw() != cert.subject().as_raw()).then(|| cert.validity().not_after.timestamp())
    });
    Some(above.fold(cert_info(leaf).ok()?.not_after, i64::min))
}

/// [`cert_info`] of the first certificate in a PEM bundle.
pub fn cert_info_pem(pem: &str) -> Result<CertInfo> {
    cert_info(&certs(pem)?[0])
}

/// Serial numbers (hex) listed in a PEM CRL.
pub fn crl_serials(crl_pem: &str) -> Result<Vec<String>> {
    let der = CertificateRevocationListDer::from_pem_slice(crl_pem.as_bytes())?;
    let (_, crl) = x509_parser::parse_x509_crl(der.as_ref()).map_err(|_| PkiError::Invalid("unparsable CRL"))?;
    Ok(crl
        .iter_revoked_certificates()
        .map(|r| hex_encode(r.raw_serial()))
        .collect())
}

fn pem_cert(der: &CertificateDer<'_>) -> String {
    let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Client-certificate verifier whose CRL set can be replaced at runtime (ADR 0005: revocations
/// apply to new TLS handshakes without restarting the listener). Trust anchors are fixed.
#[derive(Debug)]
pub struct RevocableVerifier {
    roots: Arc<RootCertStore>,
    hints: Vec<TlsName>,
    inner: RwLock<Arc<dyn ClientCertVerifier>>,
}

impl RevocableVerifier {
    pub fn new(roots_pem: &str, crls_pem: &[String]) -> Result<Arc<Self>> {
        let roots = Arc::new(roots(roots_pem)?);
        let inner = build_verifier(roots.clone(), crls_pem)?;
        let hints = inner.root_hint_subjects().to_vec();
        Ok(Arc::new(Self {
            roots,
            hints,
            inner: RwLock::new(inner),
        }))
    }

    /// Replace the CRLs (PEM). Certificates of issuers without a CRL (the legacy CA, the
    /// administrator browser certificate) keep working: unknown status is allowed.
    pub fn set_crls(&self, crls_pem: &[String]) -> Result<()> {
        let next = build_verifier(self.roots.clone(), crls_pem)?;
        *self.inner.write().unwrap() = next;
        Ok(())
    }

    fn current(&self) -> Arc<dyn ClientCertVerifier> {
        self.inner.read().unwrap().clone()
    }
}

fn build_verifier(roots: Arc<RootCertStore>, crls_pem: &[String]) -> Result<Arc<dyn ClientCertVerifier>> {
    let mut crls = Vec::new();
    for pem in crls_pem {
        crls.push(CertificateRevocationListDer::from_pem_slice(pem.as_bytes())?);
    }
    Ok(WebPkiClientVerifier::builder_with_provider(roots, provider())
        .with_crls(crls)
        .only_check_end_entity_revocation()
        .allow_unknown_revocation_status()
        .allow_unauthenticated()
        .build()?)
}

impl ClientCertVerifier for RevocableVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[TlsName] {
        &self.hints
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        self.current().verify_client_cert(end_entity, intermediates, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.current().verify_tls12_signature(message, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.current().verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.current().supported_verify_schemes()
    }
}

/// TLS 1.3 server config whose client verifier trusts `roots_pem` (legacy CA and/or the root of
/// the issuing CA, in one bundle) and applies replaceable CRLs. Client certificates stay optional
/// at the handshake (enrollment and health work without one).
pub fn server_config_revocable(
    cert_pem: &str,
    key_pem: &str,
    roots_pem: &str,
    crls_pem: &[String],
) -> Result<(Arc<ServerConfig>, Arc<RevocableVerifier>)> {
    let verifier = RevocableVerifier::new(roots_pem, crls_pem)?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier.clone())
        .with_single_cert(certs(cert_pem)?, key(key_pem)?)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // A resumed session skips client-certificate verification, which would let a revoked
    // certificate back in: every connection performs a full handshake.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok((Arc::new(config), verifier))
}

/// Verify a client chain (leaf first, then intermediates) as the edge does. Used by tests and
/// diagnostics.
pub fn verify_client_chain(roots_pem: &str, chain_pem: &str, crls_pem: &[String]) -> Result<()> {
    let chain = certs(chain_pem)?;
    let verifier = build_verifier(Arc::new(roots(roots_pem)?), crls_pem)?;
    verifier.verify_client_cert(&chain[0], &chain[1..], UnixTime::now())?;
    Ok(())
}

/// Verify a server chain (leaf first) for `server_name` against `roots_pem`.
pub fn verify_server_chain(roots_pem: &str, chain_pem: &str, server_name: &str) -> Result<()> {
    let chain = certs(chain_pem)?;
    use rustls::client::danger::ServerCertVerifier;
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots(roots_pem)?), provider())
        .build()
        .map_err(|_| PkiError::Invalid("server verifier"))?;
    let name = rustls_pki_types::ServerName::try_from(server_name.to_string())
        .map_err(|_| PkiError::Invalid("server name"))?;
    verifier.verify_server_cert(&chain[0], &chain[1..], &name, &[], UnixTime::now())?;
    Ok(())
}

/// Generate a device TLS key and CSR (client side). Returns (csr_pem, key_pem).
pub fn device_csr(device_label: &str) -> Result<(String, String)> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.distinguished_name = name(device_label);
    let csr = params.serialize_request(&key)?;
    Ok((csr.pem()?, key.serialize_pem()))
}

/// TLS 1.3-only server config. Client certificates chaining to `ca_pem` are verified when sent,
/// but are optional at the handshake (enrollment and health need to work without one).
pub fn server_config(cert_pem: &str, key_pem: &str, ca_pem: &str) -> Result<Arc<ServerConfig>> {
    let provider = provider();
    let roots = Arc::new(roots(ca_pem)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .allow_unauthenticated()
        .build()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs(cert_pem)?, key(key_pem)?)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// TLS 1.3-only client config trusting `ca_pem`, optionally presenting a client certificate.
pub fn client_config(ca_pem: &str, identity: Option<(&str, &str)>) -> Result<Arc<ClientConfig>> {
    client_config_versions(ca_pem, identity, &[&rustls::version::TLS13])
}

/// Client config restricted to specific protocol versions (used to prove TLS 1.2 is refused).
pub fn client_config_versions(
    ca_pem: &str,
    identity: Option<(&str, &str)>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_root_certificates(roots(ca_pem)?);
    let mut config = match identity {
        Some((cert_pem, key_pem)) => builder.with_client_auth_cert(certs(cert_pem)?, key(key_pem)?)?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn roots(ca_pem: &str) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in certs(ca_pem)? {
        store.add(cert)?;
    }
    Ok(store)
}

fn certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(PkiError::Invalid("no certificate in PEM"));
    }
    Ok(certs)
}

fn key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    Ok(PrivateKeyDer::from_pem_slice(pem.as_bytes())?)
}

fn name(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "GUIDE Lab");
    dn.push(DnType::CommonName, common_name);
    dn
}

fn validity(params: &mut CertificateParams, days: i64) {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(days);
    // F-20: 128 random bits from the TLS provider's CSPRNG (positive, RFC 5280 ≤ 20 octets).
    let mut serial = [0u8; 16];
    provider()
        .secure_random
        .fill(&mut serial)
        .expect("operating system RNG");
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
}

/// Write a file atomically with the given Unix mode. The temporary file `<name>.<random>.tmp` beside
/// it belongs to this call alone: `serve` and a console command may write the same file at once.
pub fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut unique = [0u8; 8];
    provider()
        .secure_random
        .fill(&mut unique)
        .map_err(|_| PkiError::Invalid("operating system RNG"))?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", hex_encode(&unique)));
    let tmp = Path::new(&tmp);
    let written = write_and_publish(tmp, path, bytes, mode);
    if written.is_err() {
        let _ = fs::remove_file(tmp);
    }
    written
}

fn write_and_publish(tmp: &Path, path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(tmp, fs::Permissions::from_mode(mode))?;
    }
    let _ = mode;
    fs::rename(tmp, path)?;
    // The new name survives a power cut only once its directory is on disk. Not every filesystem
    // can do that (network mounts).
    #[cfg(unix)]
    if let Some(Ok(dir)) = path.parent().map(fs::File::open) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serials_are_random_and_positive() {
        let serial = |_: u8| {
            let mut params = CertificateParams::default();
            validity(&mut params, 1);
            params.serial_number.unwrap().to_bytes()
        };
        let (a, b) = (serial(0), serial(1));
        assert_ne!(a, b);
        assert_eq!(a.len(), 16);
        assert!(a[0] & 0x80 == 0 && a[0] != 0);
    }

    #[test]
    fn issues_server_and_device_certificates() {
        let ca = Ca::generate("GUIDE Test CA").unwrap();
        let (server_cert, server_key) = ca.issue_server(DEFAULT_SERVER_NAMES).unwrap();
        let (csr, device_key) = device_csr("device-1").unwrap();
        let device_cert = ca.sign_device_csr(&csr, "device-1").unwrap();

        assert!(server_config(&server_cert, &server_key, &ca.cert_pem).is_ok());
        assert!(client_config(&ca.cert_pem, Some((&device_cert, &device_key))).is_ok());
        assert_eq!(fingerprint_pem(&device_cert).unwrap().len(), 43);
        assert_ne!(
            fingerprint_pem(&device_cert).unwrap(),
            fingerprint_pem(&server_cert).unwrap()
        );
    }

    #[test]
    fn rejects_garbage_csr() {
        let ca = Ca::generate("GUIDE Test CA").unwrap();
        assert!(
            ca.sign_device_csr(
                "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n",
                "x"
            )
            .is_err()
        );
    }

    /// Two processes write the same file: each write is whole, and neither touches what the other has
    /// not published yet.
    #[test]
    fn concurrent_writers_do_not_share_a_temporary_file() {
        let dir = std::env::temp_dir().join(format!("guide-pki-yaz-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("arsiv.jsonl");
        std::thread::scope(|scope| {
            for writer in 0..4u8 {
                let path = &path;
                scope.spawn(move || {
                    for _ in 0..100 {
                        write_file(path, &vec![writer; 200_000], 0o600).unwrap();
                        let seen = fs::read(path).unwrap();
                        assert!(seen.len() == 200_000 && seen.iter().all(|b| *b == seen[0]));
                    }
                });
            }
        });
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "nothing left behind");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ca_key_is_private_and_not_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("guide-pki-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let paths = CaPaths::in_dir(&dir);
        let ca = Ca::generate("GUIDE Test CA").unwrap();
        ca.save(&paths).unwrap();
        assert_eq!(fs::metadata(&paths.key).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(ca.save(&paths).is_err());
        let loaded = Ca::load(&paths).unwrap();
        assert!(loaded.issue_server(&["localhost"]).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    // ---- ADR 0005 (E03 and CSR handling)

    fn issuing() -> (Ca, IssuingCa) {
        let root = Ca::generate_root("GUIDE Root").unwrap();
        let issuing = root
            .issue_intermediate("GUIDE Edge Issuing CA", &["guide.test"], 365)
            .unwrap();
        (root, issuing)
    }

    #[test]
    fn intermediate_is_constrained() {
        let (root, issuing) = issuing();
        assert!(root.issue_intermediate("x", &["guide.test"], 366).is_err(), "≤ 1 year");
        assert!(
            root.issue_intermediate("x", &[], 30).is_err(),
            "nameConstraints required"
        );
        assert!(
            Ca::generate("legacy")
                .unwrap()
                .issue_intermediate("x", &["guide.test"], 30)
                .is_err(),
            "pathLen 0 CA cannot sign a CA"
        );
        let info = cert_info(&certs(&issuing.cert_pem).unwrap()[0]).unwrap();
        assert!(info.is_ca);
        assert_eq!(info.path_len, Some(0));
        let ders = certs(&issuing.cert_pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&ders[0]).unwrap();
        let ku = cert.key_usage().unwrap().unwrap().value;
        assert!(ku.key_cert_sign() && ku.crl_sign() && !ku.digital_signature());
        let eku = cert.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        assert!(cert.name_constraints().unwrap().is_some());
        assert!(info.not_after - OffsetDateTime::now_utc().unix_timestamp() <= 366 * 86400);
    }

    /// E03: the issuing CA cannot make a usable server certificate or a usable sub-CA.
    #[test]
    fn e03_issuing_ca_cannot_sign_servers_and_path_len_is_enforced() {
        let (root, issuing) = issuing();
        let issuer = issuing.issuer().unwrap();

        // A device certificate through the chain verifies.
        let (csr, _) = device_csr("ignored").unwrap();
        let device = issuing.sign_device_csr(&csr, "dev-1").unwrap();
        verify_client_chain(&root.cert_pem, &format!("{}{}", device.cert_pem, issuing.cert_pem), &[]).unwrap();

        // A server certificate forged with the issuing key is refused by a TLS client.
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["guide.test".to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let forged = params.signed_by(&key, &issuer).unwrap();
        assert!(
            verify_server_chain(
                &root.cert_pem,
                &format!("{}{}", forged.pem(), issuing.cert_pem),
                "guide.test"
            )
            .is_err()
        );

        // A sub-CA under the issuing CA breaks pathLen=0: its leaves are refused.
        let sub_key = KeyPair::generate().unwrap();
        let mut sub = CertificateParams::default();
        sub.distinguished_name = name("rogue");
        sub.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        sub.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let sub_cert = sub.signed_by(&sub_key, &issuer).unwrap();
        let sub_issuer = Issuer::from_ca_cert_pem(&sub_cert.pem(), sub_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::default();
        leaf.distinguished_name = name("rogue-device");
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf = leaf.signed_by(&leaf_key, &sub_issuer).unwrap();
        let chain = format!("{}{}{}", leaf.pem(), sub_cert.pem(), issuing.cert_pem);
        assert!(verify_client_chain(&root.cert_pem, &chain, &[]).is_err());
    }

    #[test]
    fn csr_signature_and_key_type_are_checked() {
        let (_, issuing) = issuing();
        let (csr, _) = device_csr("x").unwrap();
        // Tamper with the CSR body (flip one byte of the DER) and re-armour it.
        let mut der = rustls_pki_types::CertificateSigningRequestDer::from_pem_slice(csr.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec();
        let n = der.len() / 2;
        der[n] ^= 0x01;
        let body = base64::engine::general_purpose::STANDARD.encode(&der);
        let tampered = format!("-----BEGIN CERTIFICATE REQUEST-----\n{body}\n-----END CERTIFICATE REQUEST-----\n");
        assert!(issuing.sign_device_csr(&tampered, "d").is_err());
        // RSA keys are not accepted for device TLS certificates.
        let rsa = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256);
        if let Ok(rsa) = rsa {
            let csr = CertificateParams::default()
                .serialize_request(&rsa)
                .unwrap()
                .pem()
                .unwrap();
            assert!(issuing.sign_device_csr(&csr, "d").is_err());
        }
        // The subject is the edge's choice, not the CSR's.
        let issued = issuing.sign_device_csr(&csr, "device-42").unwrap();
        let ders = certs(&issued.cert_pem).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&ders[0]).unwrap();
        assert!(cert.subject().to_string().contains("CN=device-42"));
        assert!(issued.not_after - OffsetDateTime::now_utc().unix_timestamp() <= 91 * 86400);
    }

    #[test]
    fn crl_revokes_only_listed_certificates() {
        let (root, issuing) = issuing();
        let legacy = Ca::generate("Legacy").unwrap();
        let (csr, _) = device_csr("x").unwrap();
        let a = issuing.sign_device_csr(&csr, "a").unwrap();
        let b = issuing.sign_device_csr(&csr, "b").unwrap();
        let crl = issuing.crl(&[(a.serial_hex.clone(), 1_700_000_000)], 2).unwrap();
        assert_eq!(crl_serials(&crl).unwrap(), vec![a.serial_hex.clone()]);
        let roots = format!("{}{}", root.cert_pem, legacy.cert_pem);
        let crls = vec![crl];
        assert!(verify_client_chain(&roots, &format!("{}{}", a.cert_pem, issuing.cert_pem), &crls).is_err());
        verify_client_chain(&roots, &format!("{}{}", b.cert_pem, issuing.cert_pem), &crls).unwrap();
        // Legacy-CA certificates have no covering CRL and still verify.
        let (lcsr, _) = device_csr("l").unwrap();
        verify_client_chain(&roots, &legacy.sign_device_csr(&lcsr, "l").unwrap(), &crls).unwrap();
        // Reload round trip.
        let loaded = IssuingCa::from_pem(issuing.chain_pem.clone(), issuing.key_pem.clone()).unwrap();
        assert_eq!(loaded.root_pem().unwrap().trim(), root.cert_pem.trim());
        assert!(
            IssuingCa::from_pem(root.cert_pem.clone(), root.key_pem.clone()).is_err(),
            "root is not an issuing CA"
        );
        let other = root.issue_intermediate("other", &["guide.test"], 30).unwrap();
        assert!(
            IssuingCa::from_pem(issuing.chain_pem.clone(), other.key_pem.clone()).is_err(),
            "mismatched key"
        );
    }

    /// pki-2: the yearly issuing CA change must not shut out devices of the previous one. The TLS
    /// verifier picks a CRL by issuer name alone and checks its signature with the key in the
    /// device's own chain, so two issuing CAs may never share a name.
    #[test]
    fn a_new_issuing_ca_keeps_the_certificates_of_the_old_one_working() {
        let root = Ca::generate_root("GUIDE Root").unwrap();
        let make = || {
            root.issue_intermediate("GUIDE Edge Issuing CA", &["guide.test"], 365)
                .unwrap()
        };
        let (old, new) = (make(), make());
        let (csr, _) = device_csr("x").unwrap();
        let device = old.sign_device_csr(&csr, "device").unwrap();
        let chain = format!("{}{}", device.cert_pem, old.cert_pem);
        let crl = new.crl(&[], 1).unwrap();
        verify_client_chain(&root.cert_pem, &chain, &[crl]).unwrap();
    }

    /// pki-6: a chain ends with its issuing CA, so no certificate claims to outlive it.
    #[test]
    fn a_device_certificate_never_outlives_its_issuing_ca() {
        let root = Ca::generate_root("GUIDE Root").unwrap();
        let issuing = root.issue_intermediate("x", &["guide.test"], 30).unwrap();
        let (csr, _) = device_csr("x").unwrap();
        let issued = issuing.sign_device_csr(&csr, "device").unwrap();
        assert_eq!(issued.not_after, issuing.not_after().unwrap());
    }
}
