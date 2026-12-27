use super::*;
#[test]
fn client_builds_with_preconfigured_tls() {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["guide.test".into()]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = p.self_signed(&ca_key).unwrap();
    let cfg = crate::tls::client_config(ca.pem().as_bytes(), None).unwrap();
    let c = ApiClient::new("https://guide.test:8443", cfg.clone()).unwrap();
    assert_eq!(c.base(), "https://guide.test:8443/api/v1");
    assert!(ApiClient::new("http://guide.test:8443", cfg).is_err());
}

/// An edge that reads one request per connection and answers with `reply` (empty: the
/// connection just ends). Returns the client and the number of requests that arrived.
async fn fake_edge(reply: &'static str) -> (ApiClient, Arc<std::sync::atomic::AtomicUsize>) {
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = seen.clone();
    let (url, ca) = serve(move |_, _| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        reply.to_owned()
    })
    .await;
    let cfg = crate::tls::client_config(ca.as_bytes(), None).unwrap();
    (ApiClient::new(&url, cfg).unwrap(), seen)
}

/// The answer `status` with a JSON body.
pub(crate) fn json(status: u16, body: impl serde::Serialize) -> String {
    let b = serde_json::to_string(&body).unwrap();
    format!(
        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}",
        b.len()
    )
}

/// A TLS server that answers every request (`METHOD /path`, body) with what `reply` returns.
/// Gives its address and the certificate to trust.
pub(crate) async fn serve<R: Into<Vec<u8>> + Send>(
    reply: impl Fn(&str, &str) -> R + Send + 'static,
) -> (String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut s) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut got = vec![];
            let mut buf = vec![0u8; 8192];
            let request = loop {
                match s.read(&mut buf).await {
                    Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                    _ => break None,
                }
                let text = String::from_utf8_lossy(&got).into_owned();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head
                    .lines()
                    .find_map(|l| l.to_lowercase().strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap_or(0usize);
                if body.len() >= length {
                    let line = head.lines().next().unwrap_or_default();
                    let line = line.trim_end_matches(" HTTP/1.1").replace("/api/v1", "");
                    break Some((line, body.to_owned()));
                }
            };
            if let Some((line, body)) = request {
                let answer: Vec<u8> = reply(&line, &body).into();
                let _ = s.write_all(&answer).await;
                let _ = s.shutdown().await;
            }
        }
    });
    (format!("https://localhost:{port}"), cert.pem())
}

#[tokio::test]
async fn enrollment_is_sent_once_and_a_lost_answer_asks_for_a_new_code() {
    let req = EnrollRequest {
        code: "K".into(),
        username: "u".into(),
        password: "p".into(),
        device_name: "d".into(),
        sign_public_key: String::new(),
        wrap_public_key: String::new(),
        challenge_id: Uuid::nil(),
        challenge_signature: String::new(),
        csr: None,
    };
    let cases = [
        ("", "ENROLLMENT_UNCONFIRMED"),
        (
            "HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            "ENROLLMENT_UNCONFIRMED",
        ),
        (
            "HTTP/1.1 201 Created\r\ncontent-length: 500\r\nconnection: close\r\n\r\n{",
            "ENROLLMENT_UNCONFIRMED",
        ),
        // The edge's own refusal is an answer.
        (
            "HTTP/1.1 422 X\r\ncontent-length: 62\r\nconnection: close\r\n\r\n{\"code\":\"VALIDATION_FAILED\",\"requestId\":\"r\",\"retryable\":false}",
            "VALIDATION_FAILED",
        ),
    ];
    for (reply, code) in cases {
        let (api, seen) = fake_edge(reply).await;
        let e = api.enroll(&req).await.unwrap_err();
        assert_eq!(e.code(), code, "{reply}: {e}");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1, "{reply}");
        assert!(!e.is_retryable());
        if code == "ENROLLMENT_UNCONFIRMED" {
            assert!(e.suggestion().contains("yeni kod"));
        }
    }
    // Never reached the edge: the code is untouched, this is an ordinary connection error.
    let cfg = crate::tls::client_config(
        rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap()
            .pem()
            .as_bytes(),
        None,
    )
    .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let api = ApiClient::new(&format!("https://localhost:{port}"), cfg).unwrap();
    assert!(matches!(api.enroll(&req).await, Err(ClientError::Network(_))));
}

#[test]
fn list_shapes_and_errors() {
    let a: ListOf<u32> = serde_json::from_str("[1,2]").unwrap();
    assert_eq!(a.into_vec(), [1, 2]);
    let b: ListOf<u32> = serde_json::from_str(r#"{"items":[3],"nextCursor":null}"#).unwrap();
    assert_eq!(b.into_vec(), [3]);
    let e = ClientError::from_api(
        409,
        br#"{"code":"VERSION_CONFLICT","requestId":"r1","retryable":false}"#,
    );
    assert_eq!(e.code(), "VERSION_CONFLICT");
    assert!(!e.is_retryable());
    assert!(e.suggestion().contains("yeniden"));
    assert!(ClientError::from_api(503, b"").is_retryable());
    assert_eq!(urlencode("ayşe k"), "ay%C5%9Fe%20k");
    let id = Uuid::nil();
    assert_eq!(
        msg_path(message_api::DEVICES, id),
        format!("/conversations/{id}/devices")
    );
    // Plain reject stays a valid VersionRequest; with reason it carries INTEGRITY_FAILED.
    assert!(serde_json::from_value::<VersionRequest>(serde_json::to_value(reject_body(7, None)).unwrap()).is_ok());
    assert_eq!(
        serde_json::to_string(&reject_body(7, Some(RejectReason::IntegrityFailed))).unwrap(),
        r#"{"expectedVersion":7,"reason":"INTEGRITY_FAILED"}"#
    );
}

/// The edge ends the handshake of an expired client certificate without a reason the client could
/// read; the certificate itself tells the client what happened.
#[tokio::test]
async fn an_expired_certificate_is_named_and_not_retried() {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = p.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&p, &ca_key);
    let signed = |names: Vec<String>, end: i32| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(names).unwrap();
        p.not_before = rcgen::date_time_ymd(2025, 1, 1);
        p.not_after = rcgen::date_time_ymd(end, 1, 1);
        (p.signed_by(&key, &issuer).unwrap(), key)
    };
    let (server, server_key) = signed(vec!["localhost".into()], 2090);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crate::tls::provider())
        .build()
        .unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refused = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = refused.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            if acceptor.accept(tcp).await.is_err() {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    let (leaf, key) = signed(vec![], 2026);
    let life = crate::tls::cert_life(leaf.pem().as_bytes()).unwrap();
    let cfg =
        crate::tls::client_config(ca.pem().as_bytes(), Some((leaf.pem().as_bytes(), &key.serialize_der()))).unwrap();
    let url = format!("https://localhost:{port}");
    let api = ApiClient::new(&url, cfg.clone())
        .unwrap()
        .with_cert_end(Some(life.not_after));
    let e = api.login("u", "p").await.unwrap_err();
    assert_eq!(e.code(), "CERT_EXPIRED", "{e:?}");
    assert!(!e.is_retryable());
    assert_eq!(refused.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A certificate that is still valid leaves a network error a network error.
    let api = ApiClient::new(&url, cfg).unwrap().with_cert_end(Some(i64::MAX));
    let e = api.explain(ClientError::Network("reset".into()));
    assert_eq!(e.code(), "NETWORK");
}

/// Only the end of the session costs the refresh token: a device that is briefly on another network
/// stays signed in.
#[tokio::test]
async fn a_refused_address_keeps_the_refresh_token() {
    let answers = Arc::new(std::sync::Mutex::new(vec![
        json(
            401,
            serde_json::json!({"code": "session_ended", "requestId": "r", "retryable": false}),
        ),
        json(
            200,
            serde_json::json!({"accessToken": "a", "refreshToken": "R2", "accessExpiresAt": "2000-01-01T00:00:00Z", "refreshExpiresAt": "2000-01-01T00:00:00Z"}),
        ),
        json(
            400,
            serde_json::json!({"code": "bad_host", "requestId": "r", "retryable": false}),
        ),
        json(
            403,
            serde_json::json!({"code": "address_not_allowed", "requestId": "r", "retryable": false}),
        ),
    ]));
    let (url, ca) = serve(move |_, _| answers.lock().unwrap().pop().unwrap()).await;
    let token = Arc::new(std::sync::Mutex::new(Some("R1".to_owned())));
    let (sink, source) = (token.clone(), token.clone());
    let cfg = crate::tls::client_config(ca.as_bytes(), None).unwrap();
    let api = ApiClient::new(&url, cfg)
        .unwrap()
        .with_refresh_sink(Arc::new(move |t: Option<&str>| {
            *sink.lock().unwrap() = t.map(str::to_owned);
        }))
        .with_refresh_source(Arc::new(move || source.lock().unwrap().clone()));
    api.set_refresh_token("R1".into()).await;
    let kept = || token.lock().unwrap().clone();
    assert_eq!(api.access_token().await.unwrap_err().code(), "address_not_allowed");
    assert_eq!(api.access_token().await.unwrap_err().code(), "bad_host");
    assert_eq!(kept().as_deref(), Some("R1"));
    // Back on the right network. The token's end is long past by this device's (wrong) clock.
    assert_eq!(api.access_token().await.unwrap(), "a");
    assert_eq!(api.access_token().await.unwrap(), "a");
    assert_eq!(kept().as_deref(), Some("R2"));
    assert!(api.refresh_now("a").await.unwrap_err().ends_session());
    assert_eq!(kept(), None);
}

#[tokio::test]
async fn one_unreadable_message_does_not_cost_the_page() {
    let (good, bad) = (Uuid::new_v4(), Uuid::new_v4());
    let keys = crate::tests::key("sender");
    let header = MessageHeader {
        protocol: PROTOCOL_VERSION,
        message_id: good,
        conversation_id: good,
        conversation_version: 1,
        sender_user_id: good,
        sender_device_id: good,
        sender_key_version: 1,
        sent_at: "2026-12-01T00:00:00Z".into(),
    };
    let plain = MessagePlain {
        text: "x".into(),
        reply_to: None,
        transfer_ids: vec![],
    };
    let to = guide_crypto::message::RecipientKey {
        device_id: good,
        key_version: 1,
        wrap_public_key: keys.wrap_public_b64(),
    };
    let good_view = MessageView {
        message_id: good,
        conversation_id: good,
        sender_user_id: good,
        sender_device_id: good,
        received_at: "2026-12-01T00:00:00Z".into(),
        expires_at: "2026-12-31T00:00:00Z".into(),
        sealed: guide_crypto::message::seal_message(header, &plain, &[to], &keys).unwrap(),
        delivered_devices: 0,
        recipient_devices: 1,
    };
    let list = serde_json::json!([
        {"messageId": bad, "receivedAt": "2026-11-30T00:00:00Z", "sealed": {"format": "yeni"}},
        good_view,
        {"messageId": bad, "receivedAt": "2026-12-02T00:00:00Z"},
    ]);
    let (url, ca) = serve(move |line, _| match line {
        l if l.contains("/auth/") => json(
            200,
            serde_json::json!({"accessToken": "a", "refreshToken": "R", "accessExpiresAt": "2099-01-01T00:00:00Z", "refreshExpiresAt": "2099-01-01T00:00:00Z"}),
        ),
        _ => json(200, &list),
    })
    .await;
    let api = ApiClient::new(&url, crate::tls::client_config(ca.as_bytes(), None).unwrap()).unwrap();
    api.login("u", "p").await.unwrap();
    let b = api.pending_after(None).await.unwrap();
    assert_eq!(b.messages.iter().map(|m| m.message_id).collect::<Vec<_>>(), [good]);
    assert_eq!(b.unreadable, [bad, bad]);
    assert_eq!(b.last, message_cursor("2026-12-02T00:00:00Z", bad));
}
