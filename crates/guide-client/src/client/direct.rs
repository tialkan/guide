//! Wiring of the P2P engine (`crate::p2p`) into `Guide`: WS signaling hub, sender attempt,
//! recipient answer, T04 evidence log.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex as StdMutex;
use std::time::Instant;

use futures_util::{SinkExt, StreamExt};
use guide_contracts::{EventEnvelope, PROTOCOL_VERSION, events};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use super::*;
use crate::p2p::{self, DirectEvidence, Link, SignalMsg, SignalPort};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectOutcome {
    /// Recipient acknowledged all chunks; the edge closes the transfer with the receipt.
    Completed,
    /// Direct path unusable: report this reason on the route API, then TCP.
    Fallback(RouteReason),
}

struct Route {
    negotiation: Uuid,
    peer: Uuid,
    tx: mpsc::UnboundedSender<SignalMsg>,
}

/// Routes `rtc.*` events between the single edge WebSocket and the active negotiations.
#[derive(Default)]
pub(crate) struct SignalHub {
    /// Attached sockets (`watch`, or a send's own); the newest live one carries outbound events.
    out: StdMutex<Vec<(Uuid, mpsc::UnboundedSender<EventEnvelope>)>>,
    routes: StdMutex<HashMap<Uuid, Route>>,
}

fn rtc_event(kind: &str, transfer: Uuid, negotiation: Uuid, data: Value) -> EventEnvelope {
    EventEnvelope {
        v: PROTOCOL_VERSION,
        event_id: Uuid::new_v4(),
        kind: kind.into(),
        transfer_id: Some(transfer),
        version: None,
        payload: json!({ "negotiationId": negotiation, "data": data }),
    }
}

pub(crate) fn negotiation_of(ev: &EventEnvelope) -> Option<Uuid> {
    ev.payload.get("negotiationId")?.as_str()?.parse().ok()
}

fn from_device(ev: &EventEnvelope) -> Option<Uuid> {
    ev.payload.get("fromDeviceId")?.as_str()?.parse().ok()
}

impl SignalHub {
    pub(crate) fn attach(&self, tx: mpsc::UnboundedSender<EventEnvelope>) -> Uuid {
        let id = Uuid::new_v4();
        self.out.lock().unwrap().push((id, tx));
        id
    }

    /// Remove only the caller's own socket.
    pub(crate) fn detach(&self, id: Uuid) {
        self.out.lock().unwrap().retain(|(i, _)| *i != id);
    }

    fn attached(&self) -> bool {
        self.out.lock().unwrap().iter().any(|(_, t)| !t.is_closed())
    }

    fn send(&self, ev: EventEnvelope) -> bool {
        let out = self.out.lock().unwrap();
        out.iter()
            .rev()
            .find(|(_, t)| !t.is_closed())
            .is_some_and(|(_, t)| t.send(ev).is_ok())
    }

    /// Register a negotiation; returns its port. Outbound messages are forwarded to the WS.
    fn open(self: &Arc<Self>, transfer: Uuid, negotiation: Uuid, peer: Uuid) -> SignalPort {
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<SignalMsg>();
        self.routes.lock().unwrap().insert(
            transfer,
            Route {
                negotiation,
                peer,
                tx: in_tx,
            },
        );
        let hub = self.clone();
        tokio::spawn(async move {
            while let Some(m) = out_rx.recv().await {
                hub.send(rtc_event(&m.kind, transfer, negotiation, m.data));
            }
        });
        SignalPort { tx: out_tx, rx: in_rx }
    }

    fn close(&self, transfer: Uuid) {
        self.routes.lock().unwrap().remove(&transfer);
    }

    /// Deliver an inbound `rtc.*` event to its negotiation (same negotiation id and peer device).
    pub(crate) fn deliver(&self, ev: &EventEnvelope) -> bool {
        let Some(t) = ev.transfer_id else { return false };
        let routes = self.routes.lock().unwrap();
        let Some(r) = routes.get(&t) else { return false };
        if negotiation_of(ev) != Some(r.negotiation) || from_device(ev) != Some(r.peer) {
            return false;
        }
        let data = ev.payload.get("data").cloned().unwrap_or(Value::Null);
        r.tx.send(SignalMsg {
            kind: ev.kind.clone(),
            data,
        })
        .is_ok()
    }

    /// Answer an offer we will not take with `rtc.failed` so the sender falls back at once.
    pub(crate) fn refuse(&self, ev: &EventEnvelope) {
        if let (Some(t), Some(n)) = (ev.transfer_id, negotiation_of(ev)) {
            self.send(rtc_event(
                events::RTC_FAILED,
                t,
                n,
                p2p::failed_data(RouteReason::ConnectFailed),
            ));
        }
    }
}

/// Pump a WebSocket for the hub only (sender without a running `watch`).
async fn pump(conn: ws::WsStream, hub: &SignalHub, mut out_rx: mpsc::UnboundedReceiver<EventEnvelope>) {
    let (mut sink, mut stream) = conn.split();
    let mut alive = ws::Liveness::new();
    loop {
        tokio::select! {
            o = out_rx.recv() => match o {
                Some(ev) => if sink.send(Message::Text(serde_json::to_string(&ev).expect("json").into())).await.is_err() { return },
                None => return,
            },
            ok = alive.tick() => if !ok || sink.send(Message::Ping(Default::default())).await.is_err() { return },
            m = stream.next() => {
                alive.seen();
                match m {
                    Some(Ok(Message::Text(t))) => {
                        if let Ok(ev) = serde_json::from_str::<EventEnvelope>(&t) {
                            hub.deliver(&ev);
                        }
                    }
                    Some(Ok(Message::Ping(p))) => { let _ = sink.send(Message::Pong(p)).await; }
                    Some(Ok(_)) => {}
                    _ => return,
                }
            }
        }
    }
}

impl Guide {
    /// The engine configuration narrowed by the edge's current P2P policy (ADR 0009), read
    /// fresh for every attempt so a `policy.changed` is never missed. No policy (older edge,
    /// request failed) or an empty list: `None`, and the transfer goes over TCP.
    async fn p2p_cfg(&self) -> Option<p2p::P2pConfig> {
        let policy = self.api.me().await.ok()?.p2p_policy?;
        let cfg = self.p2p.clone().unwrap_or_default().apply_policy(&policy);
        (!cfg.allowed_cidrs.is_empty()).then_some(cfg)
    }

    /// Append evidence to `<profile>/p2p-evidence.jsonl` (addresses and counters only, no content)
    /// and emit it as progress.
    fn record_evidence(&self, mut e: DirectEvidence, outcome: &str) {
        e.outcome = outcome.into();
        e.at = now_rfc3339();
        if let Some(dir) = self.profile.journal_path().parent() {
            let p = dir.join("p2p-evidence.jsonl");
            let f = if p.exists() {
                std::fs::OpenOptions::new().append(true).open(&p)
            } else {
                crate::fsutil::create_private(&p)
            };
            if let Ok(mut f) = f {
                let _ = writeln!(f, "{}", serde_json::to_string(&e).expect("json"));
                let _ = f.sync_data();
            }
        }
        self.emit(Progress::DirectPath { evidence: e });
    }

    /// Sender: offer → channel → local pair → recipient READY (it posted DIRECT_READY) →
    /// own direct permit → stream the spool chunks. Any failure → fallback reason.
    pub(super) async fn attempt_direct(&self, v: &TransferView, env: &Envelope, dir: &Path) -> Result<DirectOutcome> {
        let id = v.transfer_id;
        let negotiation = Uuid::new_v4();
        let mut temp = None;
        if !self.hub.attached() {
            let token = self.api.access_token().await?;
            let conn = ws::connect(&self.config.edge_url, self.tls.clone(), &token).await?;
            let (tx, rx) = mpsc::unbounded_channel();
            temp = Some((conn, rx, self.hub.attach(tx)));
        }
        let mut port = self.hub.open(id, negotiation, v.recipient_device_id);
        let session = self.direct_send(v, env, dir, negotiation, &mut port);
        let out = match temp {
            Some((conn, rx, port)) => {
                let r = tokio::select! {
                    r = session => r,
                    _ = pump(conn, &self.hub, rx) => DirectOutcome::Fallback(RouteReason::ConnectFailed),
                };
                self.hub.detach(port);
                r
            }
            None => session.await,
        };
        self.hub.close(id);
        Ok(out)
    }

    async fn direct_send(
        &self,
        v: &TransferView,
        env: &Envelope,
        dir: &Path,
        negotiation: Uuid,
        port: &mut SignalPort,
    ) -> DirectOutcome {
        let id = v.transfer_id;
        let ev = DirectEvidence {
            transfer_id: id,
            negotiation_id: negotiation,
            role: "sender".into(),
            ..Default::default()
        };
        let Some(cfg) = self.p2p_cfg().await else {
            let _ = port.tx.send(SignalMsg {
                kind: events::RTC_FAILED.into(),
                data: p2p::failed_data(RouteReason::ConnectFailed),
            });
            self.record_evidence(ev, "POLICY_UNAVAILABLE");
            return DirectOutcome::Fallback(RouteReason::ConnectFailed);
        };
        let deadline = Instant::now() + cfg.setup;
        let mut link = match Link::offer(&cfg, port, deadline, ev.clone()).await {
            Ok(l) => l,
            Err(r) => {
                let _ = port.tx.send(SignalMsg {
                    kind: events::RTC_FAILED.into(),
                    data: p2p::failed_data(r),
                });
                self.record_evidence(ev, r_code(r));
                return DirectOutcome::Fallback(r);
            }
        };
        // The selected pair is recorded as soon as the channel is open, before any data: a
        // channel that drops later still leaves the pair it used (T05B mixed-pair evidence).
        self.record_evidence(link.evidence.clone(), "CHANNEL_OPEN");
        let r: std::result::Result<(), RouteReason> = async {
            let start = p2p::await_ready(&mut link, id, deadline).await?;
            let cur = self
                .api
                .get_transfer(id)
                .await
                .map_err(|_| RouteReason::ConnectFailed)?;
            if cur.state != TransferState::Direct {
                return Err(RouteReason::ConnectFailed);
            }
            let lease = self
                .api
                .lease(
                    id,
                    &LeaseRequest {
                        kind: LeaseKind::Direct,
                        expected_version: cur.version,
                        lease_id: None,
                    },
                )
                .await
                .map_err(|_| RouteReason::ConnectFailed)?;
            let lost = Arc::new(AtomicBool::new(false));
            let renew = self.spawn_lease_renewal(id, LeaseKind::Direct, Arc::new(Mutex::new(lease)), lost.clone());
            let prog = self.progress.clone();
            let res = p2p::send_stream(
                &mut link,
                &cfg,
                id,
                start..=v.chunk_count,
                |i| spool::read_chunk(dir, env, i),
                &lost,
                |d, t| {
                    prog(&Progress::Uploading {
                        transfer_id: id,
                        done: d,
                        total: t,
                    })
                },
            )
            .await;
            drop(renew);
            res
        }
        .await;
        link.collect_counters().await;
        link.close().await;
        let ev = link.evidence.clone();
        match r {
            Ok(()) => {
                self.record_evidence(ev, "DELIVERED_DIRECT");
                DirectOutcome::Completed
            }
            Err(r) => {
                self.record_evidence(ev, r_code(r));
                DirectOutcome::Fallback(r)
            }
        }
    }

    /// Recipient (under `watch --auto-accept`): answer the offer, then receive over the channel
    /// through the regular verify/publish/receipt path. Failures leave the sidecar for the
    /// TCP fallback the sender will start.
    pub(super) async fn direct_receive(&self, ev: EventEnvelope, dest: &Path) {
        let (Some(id), Some(negotiation), Some(peer)) = (ev.transfer_id, negotiation_of(&ev), from_device(&ev)) else {
            return;
        };
        let Some(cfg) = self.p2p_cfg().await else {
            self.hub.refuse(&ev);
            return;
        };
        let deadline = Instant::now() + cfg.setup;
        let ok = match (self.api.get_transfer(id).await, self.config.device_id) {
            (Ok(v), Some(me)) => {
                v.recipient_device_id == me && v.sender_device_id == peer && v.state == TransferState::Negotiating
            }
            _ => false,
        };
        if !ok {
            self.hub.refuse(&ev);
            return;
        }
        let mut port = self.hub.open(id, negotiation, peer);
        let base = DirectEvidence {
            transfer_id: id,
            negotiation_id: negotiation,
            role: "recipient".into(),
            ..Default::default()
        };
        let offer = ev.payload.get("data").cloned().unwrap_or(Value::Null);
        match Link::answer(&cfg, &mut port, offer, deadline, base.clone()).await {
            Err(r) => {
                let _ = port.tx.send(SignalMsg {
                    kind: events::RTC_FAILED.into(),
                    data: p2p::failed_data(r),
                });
                self.record_evidence(base, r_code(r));
            }
            Ok(mut link) => {
                self.record_evidence(link.evidence.clone(), "CHANNEL_OPEN");
                let res = self.receive_via(id, dest, Some(&mut link), &[]).await;
                link.collect_counters().await;
                link.close().await;
                let ev = link.evidence.clone();
                match res {
                    Ok(_) => self.record_evidence(ev, "DELIVERED_DIRECT"),
                    Err(e) => {
                        self.record_evidence(ev, "RECEIVE_FAILED");
                        self.report_failure(id, &e);
                    }
                }
            }
        }
        self.hub.close(id);
    }
}

fn r_code(r: RouteReason) -> &'static str {
    match r {
        RouteReason::ConnectFailed => "CONNECT_FAILED",
        RouteReason::ProgressTimeout => "PROGRESS_TIMEOUT",
        RouteReason::DirectReady => "DIRECT_READY",
        RouteReason::RecipientOffline => "RECIPIENT_OFFLINE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detaching_one_socket_keeps_the_other() {
        let hub = SignalHub::default();
        let (watch, mut from_watch) = mpsc::unbounded_channel();
        let (send, from_send) = mpsc::unbounded_channel();
        let own = hub.attach(send);
        hub.attach(watch);
        drop(from_send);
        hub.detach(own);
        assert!(hub.attached());
        assert!(hub.send(rtc_event(events::RTC_ICE, Uuid::new_v4(), Uuid::new_v4(), json!({}))));
        assert!(from_watch.try_recv().is_ok());
    }
}
