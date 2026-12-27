//! WebSocket signaling on the same TLS port (`/api/v1/ws`): presence, RTC relay between the two
//! parties of a transfer, and server hints (`transfer.*`, `session.revoked`, `policy.changed`).
//! File chunks never travel here.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use guide_contracts::{EventEnvelope, MAX_FRAME_BYTES, TransferState as S, events};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::services::auth::{PeerInfo, Principal};

pub const MAX_MESSAGES_PER_SECOND: u32 = 50;
/// Per-socket outgoing queue; a client that cannot keep up loses hints, not the connection state.
pub const OUTGOING_QUEUE: usize = 256;
/// F-18: open signaling sockets per user (all of the user's devices and sessions together).
pub const MAX_CONNECTIONS_PER_USER: usize = 8;

/// The server pings every socket at this interval; one that sends nothing (not even a pong) for
/// two intervals is closed. A peer that vanished without FIN would otherwise stay "online".
pub const PING_EVERY: Duration = Duration::from_secs(25);

/// How often an open socket's session, network and certificate are looked at again.
const RECHECK_EVERY: Duration = Duration::from_secs(5);

fn ping_every() -> Duration {
    #[cfg(any(test, feature = "testing"))]
    if let Some(every) = crate::testing::limits().ws_ping {
        return every;
    }
    PING_EVERY
}

enum Outgoing {
    Event(String),
    Close(&'static str),
    /// The node is going down: only a Close frame, the session stays valid (ag-1).
    GoingAway,
    Recheck,
}

struct Conn {
    user_id: String,
    device_id: Option<String>,
    session_id: Option<String>,
    ready: bool,
    tx: mpsc::Sender<Outgoing>,
}

#[derive(Default)]
pub struct Hub {
    conns: Mutex<HashMap<u64, Conn>>,
    next: AtomicU64,
}

static HUB: LazyLock<Hub> = LazyLock::new(Hub::default);

pub fn hub() -> &'static Hub {
    &HUB
}

pub fn event(kind: &str, transfer: Option<Uuid>, version: Option<u64>, payload: Value) -> String {
    serde_json::to_string(&EventEnvelope {
        v: 1,
        event_id: Uuid::new_v4(),
        kind: kind.into(),
        transfer_id: transfer,
        version,
        payload,
    })
    .unwrap_or_default()
}

impl Hub {
    /// `None` when the user already holds `MAX_CONNECTIONS_PER_USER` sockets (checked under
    /// the lock, so concurrent upgrades cannot overshoot).
    fn register(&self, p: &Principal, tx: mpsc::Sender<Outgoing>) -> Option<u64> {
        let mut conns = self.conns.lock().unwrap();
        if conns.values().filter(|c| c.user_id == p.user_id).count() >= MAX_CONNECTIONS_PER_USER {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let conn = Conn {
            user_id: p.user_id.clone(),
            device_id: p.device_id.clone(),
            session_id: p.session_id.clone(),
            ready: false,
            tx,
        };
        conns.insert(id, conn);
        Some(id)
    }

    pub fn user_connections(&self, user: &str) -> usize {
        self.conns
            .lock()
            .unwrap()
            .values()
            .filter(|c| c.user_id == user)
            .count()
    }

    fn unregister(&self, id: u64) {
        self.conns.lock().unwrap().remove(&id);
    }

    fn mark_ready(&self, id: u64) {
        if let Some(conn) = self.conns.lock().unwrap().get_mut(&id) {
            conn.ready = true;
        }
    }

    /// Presence used by route selection: a device with a ready signaling connection.
    pub fn is_online(&self, device: &str) -> bool {
        self.conns
            .lock()
            .unwrap()
            .values()
            .any(|c| c.ready && c.device_id.as_deref() == Some(device))
    }

    pub fn online_devices(&self) -> usize {
        let conns = self.conns.lock().unwrap();
        let mut devices: Vec<_> = conns
            .values()
            .filter(|c| c.ready)
            .filter_map(|c| c.device_id.clone())
            .collect();
        devices.sort();
        devices.dedup();
        devices.len()
    }

    fn send_where(&self, text: &str, matches: impl Fn(&Conn) -> bool) -> usize {
        let conns = self.conns.lock().unwrap();
        conns
            .values()
            .filter(|c| matches(c))
            .filter(|c| c.tx.try_send(Outgoing::Event(text.to_string())).is_ok())
            .count()
    }

    pub fn send_device(&self, device: &str, text: &str) -> usize {
        self.send_where(text, |c| c.device_id.as_deref() == Some(device))
    }

    pub fn deliver_notification(&self, value: &Value) {
        let kind = value["type"].as_str().unwrap_or(events::TRANSFER_CHANGED);
        let transfer = value["transferId"].as_str().and_then(|s| s.parse().ok());
        let version = value["version"].as_u64();
        let text = event(kind, transfer, version, json!({}));
        for device in value["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            self.send_device(device, &text);
        }
    }

    pub fn broadcast_policy(&self, version: i64) {
        let text = event(events::POLICY_CHANGED, None, Some(version as u64), json!({}));
        self.send_where(&text, |_| true);
        self.recheck_all();
    }

    fn close_where(&self, reason: &'static str, matches: impl Fn(&Conn) -> bool) {
        let text = event(events::SESSION_REVOKED, None, None, json!({"reason": reason}));
        let conns = self.conns.lock().unwrap();
        for conn in conns.values().filter(|c| matches(c)) {
            let _ = conn.tx.try_send(Outgoing::Event(text.clone()));
            let _ = conn.tx.try_send(Outgoing::Close(reason));
        }
    }

    pub fn close_session(&self, session: &str, reason: &'static str) {
        self.close_where(reason, |c| c.session_id.as_deref() == Some(session));
    }

    pub fn close_user(&self, user: &str, reason: &'static str) {
        self.close_where(reason, |c| c.user_id == user);
    }

    pub fn close_device(&self, device: &str, reason: &'static str) {
        self.close_where(reason, |c| c.device_id.as_deref() == Some(device));
    }

    /// Planned shutdown: every socket gets Close 1001 and no `session.revoked`. Clients take that
    /// event as the end of the session and would ask for the password after each restart.
    pub fn going_away(&self) {
        for conn in self.conns.lock().unwrap().values() {
            let _ = conn.tx.try_send(Outgoing::GoingAway);
        }
    }

    /// Ask every socket to re-validate its session and network now (policy change).
    fn recheck_all(&self) {
        for conn in self.conns.lock().unwrap().values() {
            let _ = conn.tx.try_send(Outgoing::Recheck);
        }
    }
}

/// Serve one authorized connection. Runs inside the application context.
pub async fn run(socket: WebSocket, principal: Principal, peer: PeerInfo) {
    let (mut sink, stream) = socket.split();
    let (tx, rx) = mpsc::channel(OUTGOING_QUEUE);
    let Some(id) = hub().register(&principal, tx) else {
        let _ = sink
            .send(Message::Close(Some(CloseFrame {
                code: 4029,
                reason: "too_many_connections".into(),
            })))
            .await;
        return;
    };
    let every = ping_every();
    let seen = Mutex::new(Instant::now());
    // Raced from outside the relay: a write to a dead peer can block it with the send buffer full.
    tokio::select! {
        () = relay(id, &principal, sink, stream, rx, every, &seen) => {}
        () = silence(&seen, 2 * every) => {}
        // No `session.revoked`, after which clients ask for the password: it would not help. They
        // reconnect, and TLS tells them why that fails.
        () = certificate_end(&peer) => {}
    }
    hub().unregister(id);
}

/// Resolves once nothing arrived for `limit`.
async fn silence(seen: &Mutex<Instant>, limit: Duration) {
    loop {
        let quiet = seen.lock().unwrap().elapsed();
        if quiet >= limit {
            return;
        }
        tokio::time::sleep(limit - quiet).await;
    }
}

/// Resolves once the certificate behind the socket has expired.
async fn certificate_end(peer: &PeerInfo) {
    while !peer.cert_expired() {
        tokio::time::sleep(RECHECK_EVERY).await;
    }
}

async fn relay(
    id: u64,
    principal: &Principal,
    mut sink: SplitSink<WebSocket, Message>,
    mut stream: SplitStream<WebSocket>,
    mut rx: mpsc::Receiver<Outgoing>,
    every: Duration,
    seen: &Mutex<Instant>,
) {
    let mut window = (Instant::now(), 0u32);
    let mut recheck = tokio::time::interval(RECHECK_EVERY);
    let mut ping = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            outgoing = rx.recv() => match outgoing {
                Some(Outgoing::Event(text)) => if sink.send(Message::Text(text.into())).await.is_err() { break },
                Some(Outgoing::Close(reason)) => {
                    let _ = sink.send(Message::Close(Some(CloseFrame { code: 4001, reason: reason.into() }))).await;
                    break;
                }
                Some(Outgoing::GoingAway) => {
                    let _ = sink.send(Message::Close(Some(CloseFrame { code: close_code::AWAY, reason: "restart".into() }))).await;
                    break;
                }
                Some(Outgoing::Recheck) => {
                    if !still_allowed(principal).await {
                        let _ = sink.send(Message::Text(event(events::SESSION_REVOKED, None, None, json!({"reason": "POLICY"})).into())).await;
                        let _ = sink.send(Message::Close(Some(CloseFrame { code: 4001, reason: "policy".into() }))).await;
                        break;
                    }
                }
                None => break,
            },
            _ = recheck.tick() => {
                // Revalidate the session and network periodically so revocation and CIDR changes reach open sockets...
                if !still_allowed(principal).await {
                    let _ = sink.send(Message::Text(event(events::SESSION_REVOKED, None, None, json!({})).into())).await;
                    let _ = sink.send(Message::Close(Some(CloseFrame { code: 4001, reason: "revoked".into() }))).await;
                    break;
                }
            }
            _ = ping.tick() => if sink.send(Message::Ping(Default::default())).await.is_err() { break },
            incoming = stream.next() => {
                let Some(Ok(message)) = incoming else { break };
                *seen.lock().unwrap() = Instant::now();
                let text = match message {
                    Message::Text(text) => text.to_string(),
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) => continue,
                    Message::Binary(_) => { reject(&mut sink, "binary_not_allowed").await; continue }
                };
                if window.0.elapsed() >= Duration::from_secs(1) { window = (Instant::now(), 0) }
                window.1 += 1;
                if window.1 > 2 * MAX_MESSAGES_PER_SECOND {
                    let _ = sink.send(Message::Close(Some(CloseFrame { code: 4008, reason: "rate_limited".into() }))).await;
                    break;
                }
                if window.1 > MAX_MESSAGES_PER_SECOND {
                    reject(&mut sink, "rate_limited").await;
                    continue;
                }
                if text.len() > MAX_FRAME_BYTES {
                    reject(&mut sink, "too_large").await;
                    continue;
                }
                if let Err(code) = handle(id, principal, &text).await {
                    reject(&mut sink, code).await;
                }
            }
        }
    }
}

async fn still_allowed(principal: &Principal) -> bool {
    crate::services::auth::check_cidr(principal.ip).await.is_ok()
        && crate::services::auth::session_alive(principal).await
}

async fn reject(sink: &mut SplitSink<WebSocket, Message>, code: &str) {
    let text = event("error", None, None, json!({"code": code}));
    let _ = sink.send(Message::Text(text.into())).await;
}

async fn handle(id: u64, principal: &Principal, text: &str) -> Result<(), &'static str> {
    let envelope: EventEnvelope = serde_json::from_str(text).map_err(|_| "invalid_event")?;
    if envelope.v != 1 || !events::CLIENT_EVENTS.contains(&envelope.kind.as_str()) {
        return Err("unknown_event");
    }
    if envelope.kind == events::PRESENCE_READY {
        if principal.device_id.is_none() {
            return Err("device_required");
        }
        hub().mark_ready(id);
        return Ok(());
    }
    let transfer = envelope.transfer_id.ok_or("transfer_required")?;
    let negotiation = envelope
        .payload
        .get("negotiationId")
        .and_then(Value::as_str)
        .ok_or("negotiation_required")?;
    if negotiation.parse::<Uuid>().is_err() {
        return Err("negotiation_required");
    }
    let device = principal.device_id.as_deref().ok_or("device_required")?;
    // Relaying rtc.* reaches another device: re-check revocation per message, not only on the
    // 5 s socket tick, so a revoked device cannot keep negotiating in that window.
    if !crate::services::auth::session_alive(principal).await {
        return Err("session_revoked");
    }
    let t = crate::transfers::load(&transfer.to_string())
        .await
        .map_err(|_| "unavailable")?
        .ok_or("not_found")?;
    let peer = if device == t.sender_device_id && principal.user_id == t.sender_user_id {
        t.recipient_device_id.clone()
    } else if device == t.recipient_device_id && principal.user_id == t.recipient_user_id {
        t.sender_device_id.clone()
    } else {
        return Err("not_found");
    };
    // The 1 s tick may be late: apply the setup and stall limits now, so nothing is relayed for a
    // negotiation the edge must already have moved to TCP.
    let t = crate::transfers::fresh(&t.id).await.map_err(|_| "unavailable")?;
    if !matches!(t.state(), S::Negotiating | S::Direct) || envelope.version.is_some_and(|v| v != t.version as u64) {
        return Err("stale_negotiation");
    }
    let forwarded = event(
        &envelope.kind,
        Some(transfer),
        Some(t.version as u64),
        json!({
            "negotiationId": negotiation,
            "fromDeviceId": device,
            "data": envelope.payload.get("data").cloned().unwrap_or(Value::Null),
        }),
    );
    hub().send_device(&peer, &forwarded);
    Ok(())
}
