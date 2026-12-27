//! The connection check of the setup wizard: is there a GUIDE server at this address, and does the
//! chosen root certificate belong to it? It reports and changes nothing; a phone may well be set up
//! outside the institution's network.

use std::error::Error;
use std::time::Duration;

use rustls::CertificateError;

use crate::model::CoreError;

const LIMIT: Duration = Duration::from_secs(8);

fn failed(code: &str, message: String, suggestion: &str) -> CoreError {
    CoreError::Failed {
        code: code.into(),
        message,
        suggestion: suggestion.into(),
    }
}

/// One `GET /health/live` without a client certificate and without retries. Codes:
/// `SERVER_UNREACHABLE`, `SERVER_CA_MISMATCH`, `SERVER_NAME_MISMATCH`, `SERVER_CERT_DATE`,
/// `NOT_GUIDE_SERVER`.
pub(crate) async fn probe(edge_url: &str, ca_pem: &[u8]) -> Result<(), CoreError> {
    let base = edge_url.trim().trim_end_matches('/');
    let url = reqwest::Url::parse(base).map_err(|e| CoreError::Invalid {
        message: format!("sunucu adresi geçersiz: {e}"),
    })?;
    if url.scheme() != "https" {
        return Err(CoreError::Invalid {
            message: "sunucu adresi https:// ile başlamalı".into(),
        });
    }
    let tls = guide_client::tls::client_config(ca_pem, None)?;
    let http = reqwest::Client::builder()
        .tls_backend_preconfigured((*tls).clone())
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(LIMIT)
        .build()
        .map_err(guide_client::ClientError::from)?;
    let url = format!("{base}{}/health/live", guide_contracts::API_BASE);
    let r = http.get(url).send().await.map_err(|e| explain(&e))?;
    let ok = r.status().is_success();
    let body = r.bytes().await.map_err(|e| explain(&e))?;
    let live = serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|v| v["status"] == "live");
    if ok && live { Ok(()) } else { Err(not_guide()) }
}

fn not_guide() -> CoreError {
    failed(
        "NOT_GUIDE_SERVER",
        "bu adresteki sunucu GUIDE gibi yanıt vermiyor".into(),
        "Bu adreste bir GUIDE sunucusu bulunamadı. Adresi ve bağlantı noktasını kontrol edin.",
    )
}

/// The TLS error somewhere below a request error. An `io::Error` does not name the error it wraps
/// as its source.
fn tls_error<'a>(e: &'a (dyn Error + 'static)) -> Option<&'a rustls::Error> {
    let mut next = Some(e);
    while let Some(e) = next {
        if let Some(t) = e.downcast_ref::<rustls::Error>() {
            return Some(t);
        }
        if let Some(inner) = e.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref())
            && let Some(t) = tls_error(inner)
        {
            return Some(t);
        }
        next = e.source();
    }
    None
}

fn explain(e: &(dyn Error + 'static)) -> CoreError {
    let Some(tls) = tls_error(e) else {
        return failed(
            "SERVER_UNREACHABLE",
            "bu adresteki sunucuya ulaşılamadı".into(),
            "Sunucuya ulaşılamadı. Adresi ve kurum ağına bağlı olduğunuzu kontrol edin.",
        );
    };
    let message = format!("sunucu sertifikası kabul edilmedi: {tls}");
    match tls {
        rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => failed(
            "SERVER_NAME_MISMATCH",
            message,
            "Sunucunun sertifikası bu adres için verilmemiş. Adresi yöneticinizin verdiği gibi yazın.",
        ),
        rustls::Error::InvalidCertificate(
            CertificateError::Expired
            | CertificateError::ExpiredContext { .. }
            | CertificateError::NotValidYet
            | CertificateError::NotValidYetContext { .. },
        ) => failed(
            "SERVER_CERT_DATE",
            message,
            "Sunucunun sertifikası bugün için geçerli değil. Telefonun tarihini kontrol edin; tarih doğruysa yöneticinize haber verin.",
        ),
        rustls::Error::InvalidCertificate(_) => failed(
            "SERVER_CA_MISMATCH",
            message,
            "Seçtiğiniz kök sertifika bu sunucuya ait değil. Yöneticinizden doğru sertifikayı isteyin.",
        ),
        // It speaks something else, or an older TLS.
        _ => not_guide(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As reqwest hands it over: the TLS error inside an I/O error.
    fn code(e: rustls::Error) -> String {
        match explain(&std::io::Error::other(e)) {
            CoreError::Failed { code, .. } => code,
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn address_and_certificate_errors_have_their_own_codes() {
        let cert = |c| code(rustls::Error::InvalidCertificate(c));
        assert_eq!(cert(CertificateError::UnknownIssuer), "SERVER_CA_MISMATCH");
        assert_eq!(cert(CertificateError::NotValidForName), "SERVER_NAME_MISMATCH");
        assert_eq!(cert(CertificateError::Expired), "SERVER_CERT_DATE");
        assert_eq!(code(rustls::Error::HandshakeNotComplete), "NOT_GUIDE_SERVER");
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(matches!(explain(&refused), CoreError::Failed { code, .. } if code == "SERVER_UNREACHABLE"));
    }
}
