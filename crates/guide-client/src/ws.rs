//! Realtime events over WebSocket at `/api/v1/ws` on the same TLS port.
//! Events are hints; authoritative state is always re-read from the API.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use guide_contracts::{API_BASE, EventEnvelope, PROTOCOL_VERSION, events};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use uuid::Uuid;

use crate::api::paths;
use crate::error::{ClientError, Result};

pub type WsStream = WebSocketStream<TlsStream<TcpStream>>;

/// Max accepted inbound event size (events are small control messages).
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

/// Limit for the TCP, TLS and WebSocket handshakes together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Ping period; a connection without any inbound frame for two periods is dead.
const PING_EVERY: Duration = Duration::from_secs(25);

/// Detects half-open connections (sleep, network change): no error ever arrives on those.
pub struct Liveness {
    timer: tokio::time::Interval,
    seen: tokio::time::Instant,
    every: Duration,
}

impl Default for Liveness {
    fn default() -> Self {
        Self::new()
    }
}

impl Liveness {
    pub fn new() -> Self {
        Self::every(PING_EVERY)
    }

    fn every(every: Duration) -> Self {
        let now = tokio::time::Instant::now();
        let mut timer = tokio::time::interval_at(now + every, every);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            timer,
            seen: now,
            every,
        }
    }

    /// Any inbound frame counts.
    pub fn seen(&mut self) {
        self.seen = tokio::time::Instant::now();
    }

    /// Resolves when a ping is due; `false`: the peer has been silent for two periods.
    pub async fn tick(&mut self) -> bool {
        self.timer.tick().await;
        self.seen.elapsed() < self.every * 2
    }
}

pub async fn connect(edge_url: &str, tls: Arc<rustls::ClientConfig>, access_token: &str) -> Result<WsStream> {
    tokio::time::timeout(CONNECT_TIMEOUT, handshake(edge_url, tls, access_token))
        .await
        .map_err(|_| ClientError::Network("bağlantı zaman aşımına uğradı".into()))?
}

async fn handshake(edge_url: &str, tls: Arc<rustls::ClientConfig>, access_token: &str) -> Result<WsStream> {
    let url = reqwest::Url::parse(edge_url).map_err(|e| ClientError::Profile(e.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| ClientError::Profile("sunucu adresinde ana makine yok".into()))?
        .to_owned();
    let port = url.port().unwrap_or(443);
    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| ClientError::Network(e.to_string()))?;
    let name = ServerName::try_from(host.clone()).map_err(|e| ClientError::Tls(e.to_string()))?;
    let tls_stream = TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .map_err(|e| ClientError::Network(format!("TLS: {e}")))?;
    let mut req = format!("wss://{host}:{port}{API_BASE}{}", paths::WS)
        .into_client_request()
        .map_err(|e| ClientError::Network(e.to_string()))?;
    // Token only in the header, never in the URL.
    let hv = HeaderValue::from_str(&format!("Bearer {access_token}"))
        .map_err(|_| ClientError::Other("belirteç geçersiz".into()))?;
    req.headers_mut().insert("authorization", hv);
    let cfg =
        tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default().max_message_size(Some(MAX_EVENT_BYTES));
    let (ws, resp) = tokio_tungstenite::client_async_with_config(req, tls_stream, Some(cfg))
        .await
        .map_err(|e| match e {
            tokio_tungstenite::tungstenite::Error::Http(r) => {
                ClientError::from_api(r.status().as_u16(), r.body().as_deref().unwrap_or(&[]))
            }
            e => ClientError::Network(e.to_string()),
        })?;
    let _ = resp;
    Ok(ws)
}

pub fn presence_ready() -> EventEnvelope {
    EventEnvelope {
        v: PROTOCOL_VERSION,
        event_id: Uuid::new_v4(),
        kind: events::PRESENCE_READY.into(),
        transfer_id: None,
        version: None,
        payload: serde_json::json!({}),
    }
}

pub async fn send_event(ws: &mut WsStream, ev: &EventEnvelope) -> Result<()> {
    let txt = serde_json::to_string(ev).expect("json");
    ws.send(Message::Text(txt.into()))
        .await
        .map_err(|e| ClientError::Network(e.to_string()))
}

/// Next server event; `Ok(None)` when the connection closed. Unknown/garbled frames are skipped.
pub async fn next_event(ws: &mut WsStream) -> Result<Option<EventEnvelope>> {
    while let Some(m) = ws.next().await {
        match m.map_err(|e| ClientError::Network(e.to_string()))? {
            Message::Text(t) => match serde_json::from_str::<EventEnvelope>(&t) {
                Ok(ev) if ev.v == PROTOCOL_VERSION => return Ok(Some(ev)),
                _ => continue,
            },
            Message::Ping(p) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Message::Close(_) => return Ok(None),
            _ => continue,
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn silent_peer_is_reported_dead_after_two_periods() {
        let mut l = Liveness::every(Duration::from_millis(40));
        assert!(l.tick().await, "first period: ping only");
        l.seen();
        assert!(l.tick().await, "a frame arrived in the meantime");
        let mut ok = true;
        for _ in 0..3 {
            ok = l.tick().await;
        }
        assert!(!ok, "no frame for more than two periods");
    }
}
