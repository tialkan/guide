//! rustls client configuration: TLS 1.3 only, institution CA roots, device client cert.
//! Server verification is never disabled.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::error::{ClientError, Result};

#[allow(deprecated)] // ring provider: matches the edge build; PQ KEX not needed on the LAN.
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn load_ca(ca_pem: &[u8]) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        let c = c.map_err(|e| ClientError::Tls(format!("CA PEM okunamadı: {e}")))?;
        roots
            .add(c)
            .map_err(|e| ClientError::Tls(format!("CA eklenemedi: {e}")))?;
    }
    if roots.is_empty() {
        return Err(ClientError::Tls("CA dosyasında sertifika yok".into()));
    }
    Ok(roots)
}

pub fn parse_cert_chain(cert_pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let v: std::result::Result<Vec<_>, _> = CertificateDer::pem_slice_iter(cert_pem).collect();
    let v = v.map_err(|e| ClientError::Tls(format!("sertifika PEM okunamadı: {e}")))?;
    if v.is_empty() {
        return Err(ClientError::Tls("sertifika dosyası boş".into()));
    }
    Ok(v)
}

/// Build the client config. `client` is (cert chain PEM, PKCS#8 DER private key).
pub fn client_config(ca_pem: &[u8], client: Option<(&[u8], &[u8])>) -> Result<Arc<ClientConfig>> {
    let roots = load_ca(ca_pem)?;
    let b = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| ClientError::Tls(e.to_string()))?
        .with_root_certificates(roots);
    let cfg = match client {
        Some((cert_pem, key_der)) => {
            let chain = parse_cert_chain(cert_pem)?;
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
            b.with_client_auth_cert(chain, key)
                .map_err(|e| ClientError::Tls(format!("istemci sertifikası/anahtarı uyumsuz: {e}")))?
        }
        None => b.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

/// Device TLS key (ECDSA P-256, generated on device) and CSR PEM.
/// Returns (PKCS#8 DER private key, CSR PEM). The key goes to the KeyStore only.
pub fn generate_tls_key_and_csr(common_name: &str) -> Result<(guide_crypto::zeroize::Zeroizing<Vec<u8>>, String)> {
    let kp = rcgen::KeyPair::generate().map_err(|e| ClientError::Tls(e.to_string()))?;
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| ClientError::Tls(e.to_string()))?;
    params.distinguished_name.push(rcgen::DnType::CommonName, common_name);
    let csr = params
        .serialize_request(&kp)
        .map_err(|e| ClientError::Tls(e.to_string()))?;
    let pem = csr.pem().map_err(|e| ClientError::Tls(e.to_string()))?;
    Ok((guide_crypto::zeroize::Zeroizing::new(kp.serialize_der()), pem))
}

/// CSR fingerprint as the edge computes it (`guide_pki::csr_fingerprint`):
/// base64url(SHA-256(CSR DER)). Bound into the enroll challenge signature in the CSR flow.
pub fn csr_fingerprint(csr_pem: &str) -> Result<String> {
    let der = rustls_pki_types::CertificateSigningRequestDer::from_pem_slice(csr_pem.as_bytes())
        .map_err(|e| ClientError::Tls(format!("CSR PEM okunamadı: {e}")))?;
    Ok(guide_crypto::sha256_b64(der.as_ref()))
}

/// Leaf + issuing CA (everything but a self-signed root) to present in TLS.
pub fn presented_chain(cert_pem: &str, chain_pem: &str) -> Result<String> {
    let mut out = cert_pem.trim_end().to_string();
    out.push('\n');
    for c in CertificateDer::pem_slice_iter(chain_pem.as_bytes()) {
        let c = c.map_err(|e| ClientError::Tls(format!("zincir PEM okunamadı: {e}")))?;
        if is_self_signed(c.as_ref()) {
            continue;
        }
        out.push_str(&pem_encode(c.as_ref()));
    }
    Ok(out)
}

/// Whether `presented` (leaf first) leads through its issuing CA to a root in `chain_pem` or in the
/// institution's CA file; a chain sent without its root ends at the CA it does contain. The edge
/// may take device certificates from another root than the one behind its own certificate. The
/// clock is not asked: a wrong one would refuse a good certificate.
pub fn check_issuer(presented: &str, chain_pem: &str, ca_pem: &[u8]) -> Result<()> {
    let bad = |e: String| {
        ClientError::Tls(format!(
            "sunucunun gönderdiği CA zinciri cihaz sertifikasıyla eşleşmiyor: {e}"
        ))
    };
    let mut roots = load_ca(ca_pem)?;
    let sent: Vec<_> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| bad(e.to_string()))?;
    let with_root = sent.iter().any(|c| is_self_signed(c));
    for c in sent.iter().filter(|c| !with_root || is_self_signed(c)) {
        roots.add(c.clone()).map_err(|e| bad(e.to_string()))?;
    }
    let certs = parse_cert_chain(presented.as_bytes())?;
    let started = certs.iter().filter_map(|c| validity(c).map(|(from, _)| from)).max();
    let at = u64::try_from(started.unwrap_or_default()).unwrap_or_default();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| bad(e.to_string()))?;
    verifier
        .verify_client_cert(
            &certs[0],
            &certs[1..],
            rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(at)),
        )
        .map_err(|e| bad(e.to_string()))?;
    Ok(())
}

fn pem_encode(der: &[u8]) -> String {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

/// Root detection: issuer Name == subject Name (byte comparison of the DER Names).
fn is_self_signed(der: &[u8]) -> bool {
    tbs_fields(der).is_some_and(|(issuer, _, subject)| issuer == subject)
}

/// How long a presented certificate chain works: from the leaf's start to the earliest end in the
/// chain (a device certificate may outlive the issuing CA above it). Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertLife {
    pub not_before: i64,
    pub not_after: i64,
}

impl CertLife {
    /// Two thirds of the lifetime are over.
    pub fn renewal_due(&self, now: i64) -> bool {
        now >= self.not_after - (self.not_after - self.not_before).max(0) / 3
    }

    pub fn expired(&self, now: i64) -> bool {
        now > self.not_after
    }
}

pub fn cert_life(cert_pem: &[u8]) -> Result<CertLife> {
    let bad = || ClientError::Tls("sertifikanın geçerlilik süresi okunamadı".into());
    let mut life: Option<CertLife> = None;
    for c in parse_cert_chain(cert_pem)? {
        let (not_before, not_after) = validity(c.as_ref()).ok_or_else(bad)?;
        life = Some(match life {
            None => CertLife { not_before, not_after },
            Some(l) => CertLife {
                not_after: l.not_after.min(not_after),
                ..l
            },
        });
    }
    life.ok_or_else(bad)
}

fn validity(der: &[u8]) -> Option<(i64, i64)> {
    let (_, validity, _) = tbs_fields(der)?;
    let (tag, from, _, rest) = tlv(validity)?;
    let from = asn1_time(tag, from)?;
    let (tag, to, _, _) = tlv(rest)?;
    Some((from, asn1_time(tag, to)?))
}

/// `YYMMDDHHMMSSZ` (UTCTime) or `YYYYMMDDHHMMSSZ` (GeneralizedTime), the two DER forms of RFC 5280.
fn asn1_time(tag: u8, value: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, s.len()) {
        (0x17, 12) => {
            let y: i32 = s[..2].parse().ok()?;
            (if y < 50 { 2000 + y } else { 1900 + y }, &s[2..])
        }
        (0x18, 14) => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let n = |i: usize| rest[i..i + 2].parse::<u8>().ok();
    let date = time::Date::from_calendar_date(year, time::Month::try_from(n(0)?).ok()?, n(2)?).ok()?;
    Some(date.with_hms(n(4)?, n(6)?, n(8)?).ok()?.assume_utc().unix_timestamp())
}

/// (tag, value, whole TLV, rest)
type Tlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn tlv(b: &[u8]) -> Option<Tlv<'_>> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let whole = b.get(..hdr + len)?;
    Some((tag, &whole[hdr..], whole, b.get(hdr + len..)?))
}

/// Minimal DER walk: Certificate → TBSCertificate → [version], serial, sigAlg, issuer, validity,
/// subject. Returns (issuer TLV, validity value, subject TLV).
fn tbs_fields(der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (_, cert, _, _) = tlv(der)?;
    let (_, tbs, _, _) = tlv(cert)?;
    let mut rest = tbs;
    let (tag, _, _, r) = tlv(rest)?;
    if tag == 0xa0 {
        rest = r;
        let (_, _, _, r) = tlv(rest)?;
        rest = r;
    } else {
        rest = r;
    }
    let (_, _, _, r) = tlv(rest)?; // signature alg
    let (_, _, issuer, r) = tlv(r)?;
    let (_, validity, _, r) = tlv(r)?;
    let (_, _, subject, _) = tlv(r)?;
    Some((issuer, validity, subject))
}

/// SHA-256 of the leaf certificate DER, base64url (the `certFingerprint` in enroll signatures).
pub fn cert_fingerprint(cert_pem: &[u8]) -> Result<String> {
    let chain = parse_cert_chain(cert_pem)?;
    Ok(guide_crypto::sha256_b64(chain[0].as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tls13_only_config_with_generated_ca() {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["guide.test".into()]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = p.self_signed(&ca_key).unwrap();
        let _cfg = client_config(ca.pem().as_bytes(), None).unwrap();
        let (key, csr) = generate_tls_key_and_csr("guide-device").unwrap();
        assert!(csr.contains("CERTIFICATE REQUEST"));
        assert!(!key.is_empty());
        assert!(client_config(b"", None).is_err());
        assert_eq!(csr_fingerprint(&csr).unwrap().len(), 43);
        // A self-signed root is dropped from the presented chain; the leaf stays.
        let chain = presented_chain(&ca.pem(), &ca.pem()).unwrap();
        assert_eq!(parse_cert_chain(chain.as_bytes()).unwrap().len(), 1);
    }

    #[test]
    fn a_chain_lives_until_its_first_certificate_ends() {
        let cert = |from: (i32, u8, u8), to: (i32, u8, u8)| {
            let mut p = rcgen::CertificateParams::new(vec!["guide.test".into()]).unwrap();
            p.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
            p.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
            p.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().pem()
        };
        let at = |y, m, d| rcgen::date_time_ymd(y, m, d).unix_timestamp();
        let leaf = cert((2026, 3, 1), (2026, 5, 30));
        let life = cert_life(leaf.as_bytes()).unwrap();
        assert_eq!((life.not_before, life.not_after), (at(2026, 3, 1), at(2026, 5, 30)));
        assert!(!life.renewal_due(at(2026, 4, 29)) && life.renewal_due(at(2026, 4, 30)));
        assert!(!life.expired(at(2026, 5, 30)) && life.expired(at(2026, 5, 31)));
        // The issuing CA ends first; the root's GeneralizedTime (after 2049) is read as well.
        let chain = format!(
            "{leaf}{}{}",
            cert((2025, 5, 1), (2026, 4, 30)),
            cert((2020, 1, 1), (2055, 1, 1))
        );
        let life = cert_life(chain.as_bytes()).unwrap();
        assert_eq!((life.not_before, life.not_after), (at(2026, 3, 1), at(2026, 4, 30)));
        assert!(life.renewal_due(at(2026, 4, 11)));
    }
}
