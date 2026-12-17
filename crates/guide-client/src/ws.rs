//! Realtime events over WebSocket at `/api/v1/ws` on the same TLS port.
//! Events are hints; authoritative state is always re-read from the API.

use std::sync::Arc;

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

pub async fn connect(edge_url: &str, tls: Arc<rustls::ClientConfig>, access_token: &str) -> Result<WsStream> {
    let url = reqwest::Url::parse(edge_url).map_err(|e| ClientError::Profile(e.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| ClientError::Profile("edge adresinde ana makine yok".into()))?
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
