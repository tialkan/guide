//! In-process TLS 1.3 listener (ADR 0002). The framework router is served over rustls; each
//! request carries the verified client-certificate fingerprint and the socket address as
//! extensions. Client-supplied headers with the same names are removed.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::services::auth::{PEER_CERT_HEADER, PEER_IP_HEADER, PeerInfo};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Load the TLS 1.3 server configuration from PEM files.
pub fn load_tls(
    cert: &std::path::Path,
    key: &std::path::Path,
    ca: &std::path::Path,
) -> Result<Arc<ServerConfig>, String> {
    let read = |p: &std::path::Path| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
    guide_pki::server_config(&read(cert)?, &read(key)?, &read(ca)?).map_err(|e| e.to_string())
}

/// The node's TLS configuration (ADR 0005): client certificates may chain to the configured CA
/// bundle (legacy/manual flow) or to the root of the issuing CA; the issuing CA's CRL is applied
/// and refreshed in place on every revocation. Call inside the application context.
pub async fn node_tls(cert_pem: &str, key_pem: &str, ca_pem: &str) -> Result<Arc<ServerConfig>, String> {
    use crate::services::pki_issuing;
    if let Err(code) = pki_issuing::load() {
        return Err(format!("issuing CA: {code}"));
    }
    let roots = pki_issuing::client_roots(ca_pem);
    let crls = pki_issuing::current_crl()
        .await
        .map(|crl| vec![crl])
        .unwrap_or_default();
    let (config, verifier) =
        guide_pki::server_config_revocable(cert_pem, key_pem, &roots, &crls).map_err(|e| e.to_string())?;
    pki_issuing::register_verifier(&verifier);
    Ok(config)
}

/// As [`node_tls`], reading the PEM files.
pub async fn load_node_tls(
    cert: &std::path::Path,
    key: &std::path::Path,
    ca: &std::path::Path,
) -> Result<Arc<ServerConfig>, String> {
    let read = |p: &std::path::Path| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
    node_tls(&read(cert)?, &read(key)?, &read(ca)?).await
}

/// Simultaneous connections (TLS handshakes included); further accepts wait for a free slot.
pub const MAX_CONNECTIONS: usize = 512;
/// How long open requests may finish after shutdown starts.
pub const DRAIN: Duration = Duration::from_secs(5);

/// Accept TLS connections until `shutdown` resolves, then stop accepting and give open requests up to `DRAIN` to finish. A failing `accept` (e.g. descriptor exhaustion)
/// is logged and retried; it never ends the server.
pub async fn serve(
    router: axum::Router,
    listener: TcpListener,
    config: Arc<ServerConfig>,
    shutdown: impl Future<Output = ()> + Send,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(config);
    let mut shutdown = std::pin::pin!(shutdown);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let (stop, stopping) = tokio::sync::watch::channel(false);
    loop {
        let permit = tokio::select! {
            permit = slots.clone().acquire_owned() => permit.expect("semaphore open"),
            () = &mut shutdown => break,
        };
        let (tcp, address) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "accept failed; retrying");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let mut stopping = stopping.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls = tokio::select! {
                tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)) => tls,
                _ = stopping.changed() => return,
            };
            let Ok(Ok(tls)) = tls else { return };
            let fingerprint = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|der| guide_pki::fingerprint(der));
            let peer = PeerInfo {
                ip: address.ip(),
                cert_fingerprint: fingerprint,
            };
            let service =
                router.map_request(move |request: Request<Incoming>| annotate(request.map(Body::new), &peer, address));
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(30));
            let connection = builder
                .serve_connection(TokioIo::new(tls), TowerToHyperService::new(service))
                .with_upgrades();
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => {}
                _ = stopping.changed() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(DRAIN, connection).await;
                }
            }
        });
    }
    drop(listener);
    let _ = stop.send(true);
    let _ = tokio::time::timeout(
        DRAIN + Duration::from_secs(1),
        slots.acquire_many(MAX_CONNECTIONS as u32),
    )
    .await;
    Ok(())
}

fn annotate(mut request: Request<Body>, peer: &PeerInfo, address: SocketAddr) -> Request<Body> {
    let headers = request.headers_mut();
    headers.remove(PEER_CERT_HEADER);
    headers.remove(PEER_IP_HEADER);
    for name in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-real-ip",
    ] {
        headers.remove(name);
    }
    if let Some(fp) = peer
        .cert_fingerprint
        .as_deref()
        .and_then(|f| HeaderValue::from_str(f).ok())
    {
        headers.insert(PEER_CERT_HEADER, fp);
    }
    if let Ok(ip) = HeaderValue::from_str(&peer.ip.to_string()) {
        headers.insert(PEER_IP_HEADER, ip);
    }
    request.extensions_mut().insert(peer.clone());
    request.extensions_mut().insert(ConnectInfo(address));
    request
}
