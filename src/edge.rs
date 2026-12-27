//! In-process TLS 1.3 listener (ADR 0002). The framework router is served over rustls; each
//! request carries the verified client-certificate fingerprint and the socket address as
//! extensions. Client-supplied headers with the same names are removed.
//!
//! Connections are counted in three pools, so a machine without a certificate cannot take the
//! places of enrolled devices: running handshakes, connections without a client certificate
//! (small, limited per address, short-lived) and connections with one (limited per certificate).
//! A connection that finds its pool full is closed at once; accepting never pauses.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderValue, Request};
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::config::guide::Guide;
use crate::services::audit::{self, Event};
use crate::services::auth::{PEER_CERT_HEADER, PEER_IP_HEADER, PeerInfo};
use crate::services::support::tx;

/// Long enough for a person choosing a certificate in the browser; silent connections are
/// displaced before that when places run out.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes running at once. Not part of GUIDE_MAX_CONNECTIONS.
const MAX_HANDSHAKES: usize = 256;
/// Connections one client certificate may hold; a WebSocket leaves its place on upgrade.
const MAX_PER_CERTIFICATE: usize = 32;
/// A client without a certificate only enrolls, reads the CRL or probes health: its connection
/// closes after this long, whatever it sends.
const ANONYMOUS_LIFE: Duration = Duration::from_secs(30);
/// Longest wait for the next piece of a request body. Covers reads outside the route timeout
/// (middleware), where nothing else would end a half-sent form.
const BODY_GAP: Duration = Duration::from_secs(15);

fn anonymous_life() -> Duration {
    #[cfg(any(test, feature = "testing"))]
    if let Some(life) = crate::testing::limits().anonymous_life {
        return life;
    }
    ANONYMOUS_LIFE
}

fn body_gap() -> Duration {
    #[cfg(any(test, feature = "testing"))]
    if let Some(gap) = crate::testing::limits().body_gap {
        return gap;
    }
    BODY_GAP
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

/// How long open requests may finish after shutdown starts.
pub const DRAIN: Duration = Duration::from_secs(5);

/// Whom a connection is counted under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Client {
    Address(IpAddr),
    Certificate(String),
}

/// Places for one kind of connection, counted per client.
struct Pool {
    max: usize,
    per_client: usize,
    /// When full, close the oldest connection of the client holding the most to admit one holding
    /// fewer. Only for clients that have not identified themselves.
    evicts: bool,
    places: Mutex<Places>,
}

#[derive(Default)]
struct Places {
    next: u64,
    /// In order of arrival.
    held: BTreeMap<u64, Place>,
}

struct Place {
    client: Client,
    since: Instant,
    /// Dropped with the place: the connection's `Ticket::evicted` resolves.
    _alive: oneshot::Sender<()>,
}

struct Ticket {
    pool: Arc<Pool>,
    id: u64,
    evicted: oneshot::Receiver<()>,
}

/// A connection this old may be displaced even by its own address: real handshakes take
/// milliseconds, silent ones wait for the timeout.
const SETTLED: Duration = Duration::from_secs(1);

impl Pool {
    fn new(max: usize, per_client: usize, evicts: bool) -> Arc<Self> {
        Arc::new(Self {
            max,
            per_client,
            evicts,
            places: Mutex::default(),
        })
    }

    fn enter(self: &Arc<Self>, client: Client) -> Option<Ticket> {
        let mut places = self.places.lock().unwrap();
        let mine = places.held.values().filter(|p| p.client == client).count();
        if mine >= self.per_client {
            return None;
        }
        if places.held.len() >= self.max {
            if !self.evicts {
                return None;
            }
            let victim = places.victim(mine)?;
            places.held.remove(&victim);
        }
        let id = places.next;
        places.next += 1;
        let (alive, evicted) = oneshot::channel();
        places.held.insert(
            id,
            Place {
                client,
                since: Instant::now(),
                _alive: alive,
            },
        );
        Some(Ticket {
            pool: self.clone(),
            id,
            evicted,
        })
    }
}

impl Places {
    /// The oldest place of the client with the most, unless the newcomer already holds as many and
    /// that place is still fresh (a burst of real clients behind one address).
    fn victim(&self, mine: usize) -> Option<u64> {
        let mut counts: HashMap<&Client, usize> = HashMap::new();
        for place in self.held.values() {
            *counts.entry(&place.client).or_default() += 1;
        }
        let most = counts.values().copied().max()?;
        let (id, place) = self.held.iter().find(|(_, p)| counts[&p.client] == most)?;
        (most > mine || place.since.elapsed() >= SETTLED).then_some(*id)
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.pool.places.lock().unwrap().held.remove(&self.id);
    }
}

/// The address a client is counted under. One IPv6 host owns a whole /64.
fn source(ip: IpAddr) -> Client {
    Client::Address(match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
        v4 => v4,
    })
}

/// What every connection task shares.
struct Listener {
    acceptor: TlsAcceptor,
    router: axum::Router,
    /// GUIDE_ALLOWED_CIDRS, checked before TLS. The administrator's policy stays with the request
    /// (`check_cidr`), where the client is told why it is refused.
    networks: Vec<ipnet::IpNet>,
    handshakes: Arc<Pool>,
    anonymous: Arc<Pool>,
    certified: Arc<Pool>,
    anonymous_life: Duration,
    body_gap: Duration,
    /// Last audited refusal of an outside address, and refusals since.
    outside: Mutex<(Option<Instant>, u32)>,
}

/// Accept TLS connections until `shutdown` resolves, then stop accepting and give open requests up to `DRAIN` to finish. A failing `accept` (e.g. descriptor exhaustion)
/// is logged and retried; it never ends the server. Call inside the application context.
pub async fn serve(
    router: axum::Router,
    listener: TcpListener,
    config: Arc<ServerConfig>,
    shutdown: impl Future<Output = ()> + Send,
) -> std::io::Result<()> {
    let guide = Guide::current();
    let max = guide.max_connections();
    let max_anonymous = max / 8;
    let shared = Arc::new(Listener {
        acceptor: TlsAcceptor::from(config),
        router,
        networks: guide.cidrs().map_err(std::io::Error::other)?,
        handshakes: Pool::new(MAX_HANDSHAKES, usize::MAX, true),
        anonymous: Pool::new(max_anonymous, guide.max_anonymous_per_ip(), true),
        certified: Pool::new(max - max_anonymous, MAX_PER_CERTIFICATE, false),
        anonymous_life: anonymous_life(),
        body_gap: body_gap(),
        outside: Mutex::new((None, 0)),
    });
    let mut shutdown = std::pin::pin!(shutdown);
    let (stop, stopping) = watch::channel(false);
    // Every connection task holds a sender; `recv` ends when the last one is gone.
    let (open, mut all_closed) = mpsc::channel::<()>(1);
    loop {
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
        if !shared.admits(address.ip()) {
            drop(tcp);
            shared.audit_outside();
            continue;
        }
        let (shared, stopping, open) = (shared.clone(), stopping.clone(), open.clone());
        tokio::spawn(async move {
            shared.connection(tcp, address, stopping).await;
            drop(open);
        });
    }
    drop(listener);
    drop(open);
    let _ = stop.send(true);
    let _ = tokio::time::timeout(DRAIN + Duration::from_secs(1), all_closed.recv()).await;
    Ok(())
}

impl Listener {
    fn admits(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.networks.is_empty() || self.networks.iter().any(|net| net.contains(&ip))
    }

    /// F-08 for addresses closed before TLS: at most one event a minute, without the address; the
    /// refusals in between are counted in the next one.
    fn audit_outside(&self) {
        let suppressed = {
            let mut outside = self.outside.lock().unwrap();
            if outside.0.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
                outside.1 += 1;
                return;
            }
            std::mem::replace(&mut *outside, (Some(Instant::now()), 0)).1
        };
        laravel::task::spawn(async move {
            let reason = match suppressed {
                0 => "403:address_not_allowed".to_string(),
                n => format!("403:address_not_allowed:+{n}"),
            };
            let _ = tx(async |_| {
                audit::append(Event::new("access.denied").result("denied").reason(reason.as_str())).await?;
                Ok(())
            })
            .await;
        });
    }

    async fn connection(&self, tcp: TcpStream, address: SocketAddr, mut stopping: watch::Receiver<bool>) {
        let from = source(address.ip());
        let Some(mut handshake) = self.handshakes.enter(from.clone()) else {
            return;
        };
        let tls = tokio::select! {
            tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.acceptor.accept(tcp)) => tls,
            _ = &mut handshake.evicted => return,
            _ = stopping.changed() => return,
        };
        drop(handshake);
        let Ok(Ok(tls)) = tls else { return };
        let certificate = tls.get_ref().1.peer_certificates().and_then(|certs| certs.first());
        let fingerprint = certificate.map(|der| guide_pki::fingerprint(der));
        let peer = PeerInfo {
            ip: address.ip(),
            cert_fingerprint: fingerprint.clone(),
            cert_not_after: certificate
                .and_then(|der| guide_pki::cert_info(der).ok())
                .map(|info| info.not_after * 1000),
        };
        let gap = self.body_gap;
        let service = self.router.clone().map_request(move |request: Request<Incoming>| {
            annotate(request.map(|body| Body::new(Paced::new(body, gap))), &peer, address)
        });
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(if fingerprint.is_some() { 30 } else { 10 }));
        let connection = builder
            .serve_connection(TokioIo::new(tls), TowerToHyperService::new(service))
            .with_upgrades();
        let mut connection = std::pin::pin!(connection);
        let (pool, client) = match fingerprint {
            Some(fingerprint) => (&self.certified, Client::Certificate(fingerprint)),
            None => (&self.anonymous, from),
        };
        let anonymous = matches!(client, Client::Address(_));
        let Some(mut place) = pool.enter(client) else {
            return;
        };
        tokio::select! {
            _ = connection.as_mut() => return,
            _ = &mut place.evicted => return,
            () = tokio::time::sleep(self.anonymous_life), if anonymous => {}
            _ = stopping.changed() => {}
        }
        connection.as_mut().graceful_shutdown();
        let _ = tokio::time::timeout(DRAIN, connection).await;
    }
}

/// A request body that fails when the client sends nothing for `gap` while it is being read. The
/// time the handler takes between reads does not count.
struct Paced {
    body: Incoming,
    gap: Duration,
    waiting: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Paced {
    fn new(body: Incoming, gap: Duration) -> Self {
        Self {
            body,
            gap,
            waiting: None,
        }
    }
}

impl HttpBody for Paced {
    type Data = Bytes;
    type Error = axum::BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Poll::Ready(frame) = Pin::new(&mut self.body).poll_frame(cx) {
            self.waiting = None;
            return Poll::Ready(frame.map(|f| f.map_err(Into::into)));
        }
        let gap = self.gap;
        let waiting = self.waiting.get_or_insert_with(|| Box::pin(tokio::time::sleep(gap)));
        waiting
            .as_mut()
            .poll(cx)
            .map(|()| Some(Err("no request body data within the time limit".into())))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> Client {
        source(text.parse().unwrap())
    }

    fn evicted(ticket: &mut Ticket) -> bool {
        ticket.evicted.try_recv() == Err(oneshot::error::TryRecvError::Closed)
    }

    #[test]
    fn one_address_cannot_keep_another_out_of_a_full_pool() {
        let pool = Pool::new(8, usize::MAX, true);
        let mut attacker: Vec<_> = (0..8).map(|_| pool.enter(address("10.0.0.9")).unwrap()).collect();
        // Its own fresh connections stay: a burst of real clients behind one address looks the same.
        assert!(pool.enter(address("10.0.0.9")).is_none());
        let mut other = pool.enter(address("10.0.0.7")).expect("a place for the second address");
        assert!(evicted(&mut attacker[0]) && !evicted(&mut attacker[1]));
        assert!(pool.enter(address("10.0.0.9")).is_none());
        assert!(!evicted(&mut other));
        // A finished connection gives its place back.
        attacker.clear();
        assert_eq!(pool.places.lock().unwrap().held.len(), 1);
    }

    #[test]
    fn a_silent_connection_makes_room_for_its_own_address_once_it_is_old() {
        let pool = Pool::new(4, usize::MAX, true);
        let mut silent: Vec<_> = (0..4).map(|_| pool.enter(address("10.0.0.9")).unwrap()).collect();
        std::thread::sleep(SETTLED);
        let _device = pool.enter(address("10.0.0.9")).expect("the oldest makes room");
        assert!(evicted(&mut silent[0]) && !evicted(&mut silent[1]));
    }

    #[test]
    fn identified_clients_are_limited_one_by_one_and_never_displaced() {
        let pool = Pool::new(3, 2, false);
        let device = |name: &str| Client::Certificate(name.into());
        let _held = [pool.enter(device("a")).unwrap(), pool.enter(device("a")).unwrap()];
        assert!(pool.enter(device("a")).is_none(), "per certificate");
        let _b = pool.enter(device("b")).unwrap();
        std::thread::sleep(SETTLED);
        assert!(pool.enter(device("c")).is_none(), "full: refused, nobody is displaced");
    }

    #[test]
    fn an_ipv6_host_counts_as_its_whole_network() {
        assert_eq!(address("fd00:1:2:3::1"), address("fd00:1:2:3:ffff::9"));
        assert_ne!(address("fd00:1:2:3::1"), address("fd00:1:2:4::1"));
        assert_eq!(address("::ffff:10.0.0.9"), address("10.0.0.9"));
    }
}
