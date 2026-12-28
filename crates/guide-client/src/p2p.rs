//! Direct (P2P) engine: WebRTC DataChannel with host-only, local-network candidates.
//!
//! - No STUN/TURN (`iceServers: []`); candidates are filtered to RFC1918 / ULA /
//!   link-local (loopback only when [`P2pConfig::allow_loopback`] is set, tests).
//! - mDNS candidates follow the policy flag (default: disabled).
//! - After the channel opens, the selected ICE pair (from `get_stats`) must be local on
//!   both ends before the first data byte, otherwise `CONNECT_FAILED`.
//! - The channel carries the *same sealed spool bytes* in versioned binary frames of at
//!   most [`MAX_FRAME_BYTES`] (header included). Chunks are strictly in order (the
//!   recipient's `Opener` requires it); at most `max_window` (4) unacked chunks; an ACK
//!   means the chunk passed `Opener::open_chunk` and was written to the sidecar.
//! - Setup limit (10 s) and no-progress limit (15 s) map to `CONNECT_FAILED` /
//!   `PROGRESS_TIMEOUT`; the caller then posts the route change and continues on TCP.
//!
//! See `docs/desktop/p2p.md`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use guide_contracts::{MAX_FRAME_BYTES, RouteReason, plain_chunk_len};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

// ------------------------------------------------------------------ config

#[derive(Debug, Clone)]
pub struct P2pConfig {
    /// NEGOTIATING limit: offer → channel open → local pair → recipient READY.
    pub setup: Duration,
    /// No acknowledged chunk (or frame, on the recipient) for this long → PROGRESS_TIMEOUT.
    pub stall: Duration,
    /// Organisation policy: accept/resolve mDNS (`.local`) candidates. Default off.
    pub allow_mdns: bool,
    /// Gather loopback candidates (same-host tests only). Default off.
    pub allow_loopback: bool,
    /// `bufferedAmount` above this: stop writing until it drops below `low_water`.
    pub high_water: usize,
    pub low_water: usize,
    /// Upper bound of unacknowledged chunks in flight.
    pub max_window: usize,
    /// Acceptance-test hook (T05B): the sender drops its own channel after this many
    /// acknowledged chunks. Never read from the environment or a CLI flag; only the acceptance
    /// driver's agent sets it (`--drop-own-channel-after`). Default `None`.
    pub test_drop_own_channel_after: Option<u64>,
    /// Organisation P2P policy (ADR 0009): both ends of the selected pair must lie in one of
    /// these networks. Defaults to the ADR 0006 private list; `apply_policy` sets the edge's.
    pub allowed_cidrs: Vec<ipnet::IpNet>,
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            setup: Duration::from_secs(guide_contracts::DIRECT_SETUP_SECS),
            stall: Duration::from_secs(guide_contracts::DIRECT_STALL_SECS),
            allow_mdns: false,
            allow_loopback: false,
            high_water: 1024 * 1024,
            low_water: 256 * 1024,
            max_window: 4,
            test_drop_own_channel_after: None,
            allowed_cidrs: parse_cidrs(guide_contracts::DEFAULT_PRIVATE_CIDRS.iter().copied()),
        }
    }
}

impl P2pConfig {
    /// `None` when `GUIDE_P2P=off`. Networks and mDNS come from the edge policy (`apply_policy`).
    pub fn from_env() -> Option<Self> {
        if std::env::var("GUIDE_P2P").is_ok_and(|v| v == "off" || v == "0") {
            return None;
        }
        Some(Self::default())
    }
}

impl P2pConfig {
    /// Take the edge's policy (`GET /me`). Unparseable entries are dropped, so a bad entry can
    /// only narrow the list; an empty list means no P2P.
    pub fn apply_policy(mut self, policy: &guide_contracts::P2pPolicy) -> Self {
        self.allowed_cidrs = parse_cidrs(policy.allowed_cidrs.iter().map(String::as_str));
        self.allow_mdns = policy.allow_mdns;
        self
    }

    /// Candidate filter: private/link-local (loopback if allowed) AND inside the policy.
    pub fn admits(&self, ip: IpAddr) -> bool {
        is_local_ip(ip, self.allow_loopback) && in_policy(ip, &self.allowed_cidrs)
    }
}

fn parse_cidrs<'a>(list: impl Iterator<Item = &'a str>) -> Vec<ipnet::IpNet> {
    list.filter_map(|c| c.parse().ok()).collect()
}

/// Whether `ip` (IPv4-mapped IPv6 judged by its IPv4 form) lies in one of `nets`.
pub fn in_policy(ip: IpAddr, nets: &[ipnet::IpNet]) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    nets.iter().any(|net| net.contains(&ip))
}

/// Teardown and bookkeeping calls into webrtc must not hang the sender once the peer is gone.
#[cfg(feature = "p2p")]
async fn bounded<T>(f: impl std::future::Future<Output = T>) -> Option<T> {
    tokio::time::timeout(Duration::from_secs(5), f).await.ok()
}

/// Interface names of tunnels and overlays (VPN, WireGuard, Tailscale, ZeroTier, PPP, IPsec).
/// An interface without a name cannot be judged and counts as one. The ICE library names none on
/// Windows, so nothing is gathered there and transfers go over the edge (ADR 0009).
pub fn is_tunnel_interface(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "ts",
        "zt",
        "ppp",
        "ipsec",
        "gif",
        "stf",
        "vpn",
        "nordlynx",
        "proton",
        "ipv6leakintrf",
        "mullvad",
        "wt",
        "nebula",
    ];
    let n = name.to_ascii_lowercase();
    n.trim().is_empty() || PREFIXES.iter().any(|p| n.starts_with(p))
}

/// Local / private address (RFC1918, ULA fc00::/7, link-local, loopback if allowed).
/// IPv4-mapped IPv6 is judged by its IPv4 form.
pub fn is_local_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || (allow_loopback && v4.is_loopback()),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_ip(IpAddr::V4(v4), allow_loopback);
            }
            let s = v6.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80 || (allow_loopback && v6.is_loopback())
        }
    }
}

// ------------------------------------------------------------------ framing

/// Binary frame (version 1), big-endian:
/// `v:u8 | type:u8 | transferId:[u8;16] | chunkIndex:u64 | offset:u32 | totalLen:u32 | data`.
pub const FRAME_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 1 + 1 + 16 + 8 + 4 + 4;
pub const MAX_DATA: usize = MAX_FRAME_BYTES - HEADER_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Part of a sealed chunk.
    Data = 0,
    /// `chunkIndex` passed `Opener` verification and is durable in the sidecar.
    Ack = 1,
    /// Recipient holds DIRECT_READY + its permit; send from `chunkIndex`.
    Ready = 2,
    /// Either end stops; `offset` carries an [`AbortCode`].
    Abort = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub ty: FrameType,
    pub transfer_id: Uuid,
    pub chunk_index: u64,
    pub offset: u32,
    pub total_len: u32,
    pub data: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("çerçeve kısa veya uzun")]
    Length,
    #[error("çerçeve sürümü desteklenmiyor")]
    Version,
    #[error("çerçeve türü bilinmiyor")]
    Type,
    #[error("başka aktarıma ait çerçeve")]
    Transfer,
    #[error("parça sırası dışı")]
    Order,
    #[error("parça uzunluğu uyuşmuyor")]
    TotalLen,
    #[error("çakışan veya boşluklu ofset")]
    Overlap,
    #[error("sınır dışı ofset")]
    Bounds,
}

impl Frame {
    pub fn control(ty: FrameType, transfer_id: Uuid, chunk_index: u64, code: u32) -> Self {
        Self {
            ty,
            transfer_id,
            chunk_index,
            offset: code,
            total_len: 0,
            data: Bytes::new(),
        }
    }

    pub fn encode(&self) -> Bytes {
        let mut b = Vec::with_capacity(HEADER_LEN + self.data.len());
        b.push(FRAME_VERSION);
        b.push(self.ty as u8);
        b.extend_from_slice(self.transfer_id.as_bytes());
        b.extend_from_slice(&self.chunk_index.to_be_bytes());
        b.extend_from_slice(&self.offset.to_be_bytes());
        b.extend_from_slice(&self.total_len.to_be_bytes());
        b.extend_from_slice(&self.data);
        debug_assert!(b.len() <= MAX_FRAME_BYTES);
        Bytes::from(b)
    }

    pub fn decode(b: &Bytes) -> std::result::Result<Self, FrameError> {
        if b.len() < HEADER_LEN || b.len() > MAX_FRAME_BYTES {
            return Err(FrameError::Length);
        }
        if b[0] != FRAME_VERSION {
            return Err(FrameError::Version);
        }
        let ty = match b[1] {
            0 => FrameType::Data,
            1 => FrameType::Ack,
            2 => FrameType::Ready,
            3 => FrameType::Abort,
            _ => return Err(FrameError::Type),
        };
        let transfer_id = Uuid::from_slice(&b[2..18]).map_err(|_| FrameError::Length)?;
        let chunk_index = u64::from_be_bytes(b[18..26].try_into().unwrap());
        let offset = u32::from_be_bytes(b[26..30].try_into().unwrap());
        let total_len = u32::from_be_bytes(b[30..34].try_into().unwrap());
        let data = b.slice(HEADER_LEN..);
        if ty != FrameType::Data && !data.is_empty() {
            return Err(FrameError::Length);
        }
        Ok(Self {
            ty,
            transfer_id,
            chunk_index,
            offset,
            total_len,
            data,
        })
    }
}

/// Split one sealed chunk into DATA frames.
pub fn chunk_frames(transfer_id: Uuid, index: u64, sealed: &[u8]) -> Vec<Bytes> {
    let total = sealed.len() as u32;
    sealed
        .chunks(MAX_DATA)
        .enumerate()
        .map(|(k, part)| {
            Frame {
                ty: FrameType::Data,
                transfer_id,
                chunk_index: index,
                offset: (k * MAX_DATA) as u32,
                total_len: total,
                data: Bytes::copy_from_slice(part),
            }
            .encode()
        })
        .collect()
}

/// Expected sealed length of chunk `i` (1-based).
pub fn sealed_len(size_bytes: u64, i: u64) -> usize {
    guide_crypto::cipher_len(plain_chunk_len(size_bytes, i)) as usize
}

/// Recipient side: rebuilds chunks strictly in order, rejecting overlaps/gaps/out-of-bounds.
#[derive(Debug)]
pub struct Reassembler {
    transfer_id: Uuid,
    size_bytes: u64,
    chunk_count: u64,
    next: u64,
    buf: Vec<u8>,
}

impl Reassembler {
    pub fn new(transfer_id: Uuid, size_bytes: u64, chunk_count: u64, first: u64) -> Self {
        Self {
            transfer_id,
            size_bytes,
            chunk_count,
            next: first,
            buf: Vec::new(),
        }
    }

    /// Returns a completed sealed chunk `(index, bytes)`.
    pub fn push(&mut self, f: &Frame) -> std::result::Result<Option<(u64, Vec<u8>)>, FrameError> {
        if f.transfer_id != self.transfer_id {
            return Err(FrameError::Transfer);
        }
        if f.chunk_index != self.next || f.chunk_index == 0 || f.chunk_index > self.chunk_count {
            return Err(FrameError::Order);
        }
        let want = sealed_len(self.size_bytes, f.chunk_index);
        if f.total_len as usize != want {
            return Err(FrameError::TotalLen);
        }
        if f.offset as usize != self.buf.len() {
            return Err(FrameError::Overlap);
        }
        let end = f.offset as usize + f.data.len();
        if f.data.is_empty() || end > want {
            return Err(FrameError::Bounds);
        }
        self.buf.extend_from_slice(&f.data);
        if end == want {
            self.next += 1;
            return Ok(Some((f.chunk_index, std::mem::take(&mut self.buf))));
        }
        Ok(None)
    }
}

// ------------------------------------------------------------------ signaling port

/// One signaling message (`rtc.offer|answer|ice|failed`), `data` is opaque to the edge.
#[derive(Debug, Clone)]
pub struct SignalMsg {
    pub kind: String,
    pub data: Value,
}

/// Bidirectional signaling for one negotiation. In production it is pumped over the edge
/// WebSocket (see `client::SignalHub`); in tests it is an in-memory pair.
pub struct SignalPort {
    pub tx: mpsc::UnboundedSender<SignalMsg>,
    pub rx: mpsc::UnboundedReceiver<SignalMsg>,
}

pub fn memory_pair() -> (SignalPort, SignalPort) {
    let (a_tx, b_rx) = mpsc::unbounded_channel();
    let (b_tx, a_rx) = mpsc::unbounded_channel();
    (SignalPort { tx: a_tx, rx: a_rx }, SignalPort { tx: b_tx, rx: b_rx })
}

// ------------------------------------------------------------------ evidence

/// T04 evidence: selected ICE pair (address types) and real channel counters.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectEvidence {
    pub transfer_id: Uuid,
    pub negotiation_id: Uuid,
    pub role: String,
    pub local_ip: String,
    pub local_port: u16,
    pub local_candidate_type: String,
    pub local_scope: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub remote_candidate_type: String,
    pub remote_scope: String,
    /// DataChannel (SCTP payload) counters.
    pub channel_bytes_sent: u64,
    pub channel_bytes_received: u64,
    /// ICE pair counters (includes DTLS/SCTP overhead).
    pub ice_bytes_sent: u64,
    pub ice_bytes_received: u64,
    pub chunks: u64,
    pub frames: u64,
    pub min_window: usize,
    pub outcome: String,
    pub at: String,
}

pub fn scope_of(ip: IpAddr) -> &'static str {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        i => i,
    };
    match ip {
        IpAddr::V4(v) if v.is_loopback() => "loopback",
        IpAddr::V4(v) if v.is_link_local() => "link-local",
        IpAddr::V4(v) if v.is_private() => "rfc1918",
        IpAddr::V6(v) if v.is_loopback() => "loopback",
        IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80 => "link-local",
        IpAddr::V6(v) if (v.segments()[0] & 0xfe00) == 0xfc00 => "ula",
        _ => "public",
    }
}

/// One end of the selected pair.
#[derive(Debug, PartialEq)]
struct PairEnd {
    kind: String,
    ip: IpAddr,
    port: u16,
}

/// Reads webrtc's text form of a pair, the only view it gives of the selected one:
/// `(local) udp host 192.168.1.4:5000 <-> (remote) udp host fd00::1:6000`.
/// Anything else (a name, a related address) is `None`, and the caller refuses the pair.
#[cfg_attr(not(feature = "p2p"), allow(dead_code))]
fn parse_pair(text: &str) -> Option<(PairEnd, PairEnd)> {
    let end = |s: &str| {
        let mut words = s.split(' ');
        if words.next()? != "udp" {
            return None;
        }
        let kind = words.next()?.to_string();
        let (ip, port) = words.next()?.rsplit_once(':')?;
        Some(PairEnd {
            kind,
            ip: ip.parse().ok()?,
            port: port.parse().ok()?,
        })
    };
    let (l, r) = text.strip_prefix("(local) ")?.split_once(" <-> (remote) ")?;
    Some((end(l)?, end(r)?))
}

// ------------------------------------------------------------------ link

type LinkResult<T> = std::result::Result<T, RouteReason>;

#[cfg(feature = "p2p")]
pub use rtc::Link;

/// The WebRTC engine itself (feature `p2p`, on by default; desktop and CLI).
#[cfg(feature = "p2p")]
mod rtc {
    use super::*;
    use tokio::sync::Notify;
    use webrtc::api::APIBuilder;
    use webrtc::api::setting_engine::SettingEngine;
    use webrtc::data_channel::RTCDataChannel;
    use webrtc::data_channel::data_channel_init::RTCDataChannelInit;
    use webrtc::ice::mdns::MulticastDnsMode;
    use webrtc::ice::network_type::NetworkType;
    use webrtc::ice_transport::ice_candidate::RTCIceCandidateInit;
    use webrtc::peer_connection::RTCPeerConnection;
    use webrtc::peer_connection::configuration::RTCConfiguration;
    use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
    use webrtc::stats::StatsReportType;

    /// An open, locality-checked DataChannel.
    pub struct Link {
        pc: Arc<RTCPeerConnection>,
        dc: Arc<RTCDataChannel>,
        inbox: mpsc::UnboundedReceiver<Bytes>,
        low: Arc<Notify>,
        closed: Arc<AtomicBool>,
        pub evidence: DirectEvidence,
    }

    async fn new_pc(cfg: &P2pConfig) -> LinkResult<Arc<RTCPeerConnection>> {
        let mut se = SettingEngine::default();
        se.set_ice_multicast_dns_mode(if cfg.allow_mdns {
            MulticastDnsMode::QueryOnly
        } else {
            MulticastDnsMode::Disabled
        });
        se.set_network_types(vec![NetworkType::Udp4, NetworkType::Udp6]);
        se.set_include_loopback_candidate(cfg.allow_loopback);
        let admit = cfg.clone();
        se.set_ip_filter(Box::new(move |ip| admit.admits(ip)));
        // A private address on a tunnel/overlay (Tailscale, WireGuard, VPN) is not "inside the
        // institution LAN": its traffic may leave the site. Only physical/LAN interfaces gather.
        se.set_interface_filter(Box::new(|name: &str| !is_tunnel_interface(name)));
        let api = APIBuilder::new().with_setting_engine(se).build();
        // iceServers: [] — host candidates only, no STUN/TURN.
        let pc = api
            .new_peer_connection(RTCConfiguration {
                ice_servers: vec![],
                ..Default::default()
            })
            .await
            .map_err(|_| RouteReason::ConnectFailed)?;
        Ok(Arc::new(pc))
    }

    struct Wiring {
        inbox: mpsc::UnboundedReceiver<Bytes>,
        open: Arc<Notify>,
        low: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }

    async fn wire(dc: &Arc<RTCDataChannel>, cfg: &P2pConfig) -> Wiring {
        let (tx, inbox) = mpsc::unbounded_channel();
        let open = Arc::new(Notify::new());
        let low = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        dc.on_message(Box::new(move |m| {
            let _ = tx.send(m.data);
            Box::pin(async {})
        }));
        let o = open.clone();
        dc.on_open(Box::new(move || {
            o.notify_one();
            Box::pin(async {})
        }));
        let c = closed.clone();
        dc.on_close(Box::new(move || {
            c.store(true, Ordering::SeqCst);
            Box::pin(async {})
        }));
        dc.set_buffered_amount_low_threshold(cfg.low_water).await;
        let l = low.clone();
        dc.on_buffered_amount_low(Box::new(move || {
            l.notify_one();
            Box::pin(async {})
        }))
        .await;
        Wiring {
            inbox,
            open,
            low,
            closed,
        }
    }

    async fn wait_gathered(pc: &RTCPeerConnection, deadline: Instant) -> LinkResult<()> {
        let mut g = pc.gathering_complete_promise().await;
        tokio::time::timeout_at(deadline.into(), g.recv())
            .await
            .map_err(|_| RouteReason::ConnectFailed)?;
        Ok(())
    }

    fn sdp_json(d: &RTCSessionDescription) -> Value {
        serde_json::to_value(d).unwrap_or(Value::Null)
    }

    /// Process inbound signaling until `want` arrives (returns its data). `rtc.ice` is applied,
    /// `rtc.failed` and a closed port end the attempt.
    async fn signal_until(
        pc: &RTCPeerConnection,
        sig: &mut SignalPort,
        want: &str,
        deadline: Instant,
    ) -> LinkResult<Value> {
        loop {
            let m = tokio::time::timeout_at(deadline.into(), sig.rx.recv())
                .await
                .map_err(|_| RouteReason::ConnectFailed)?
                .ok_or(RouteReason::ConnectFailed)?;
            match m.kind.as_str() {
                k if k == want => return Ok(m.data),
                guide_contracts::events::RTC_ICE => {
                    if let Ok(c) = serde_json::from_value::<RTCIceCandidateInit>(m.data) {
                        let _ = pc.add_ice_candidate(c).await;
                    }
                }
                _ => return Err(RouteReason::ConnectFailed),
            }
        }
    }

    /// The pair the ICE agent selected; both ends must be local. The recipient's channel can open
    /// a moment before its agent selects a pair, so this waits for one until `deadline`. The
    /// `nominated` flag in the stats is no substitute: a pair the agent holds twice is reported
    /// once, and the copy without the flag may win.
    async fn check_pair(
        pc: &RTCPeerConnection,
        cfg: &P2pConfig,
        deadline: Instant,
        ev: &mut DirectEvidence,
    ) -> LinkResult<()> {
        let sctp = pc.sctp();
        let dtls = sctp.transport();
        let pair = loop {
            if let Some(p) = dtls.ice_transport().get_selected_candidate_pair().await {
                break p;
            }
            if Instant::now() >= deadline {
                return Err(RouteReason::ConnectFailed);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        // `.local` names or anything unparseable cannot be proven local.
        let (l, r) = parse_pair(&pair.to_string()).ok_or(RouteReason::ConnectFailed)?;
        ev.local_ip = l.ip.to_string();
        ev.local_port = l.port;
        ev.local_candidate_type = l.kind;
        ev.local_scope = scope_of(l.ip).into();
        ev.remote_ip = r.ip.to_string();
        ev.remote_port = r.port;
        ev.remote_candidate_type = r.kind;
        ev.remote_scope = scope_of(r.ip).into();
        if !cfg.admits(l.ip) || !cfg.admits(r.ip) {
            return Err(RouteReason::ConnectFailed);
        }
        Ok(())
    }

    impl Link {
        /// Sender: create the channel and the offer, exchange SDP (non-trickle; host gathering
        /// is immediate), wait for open, verify the pair. Bounded by `deadline`.
        pub async fn offer(
            cfg: &P2pConfig,
            sig: &mut SignalPort,
            deadline: Instant,
            mut ev: DirectEvidence,
        ) -> LinkResult<Self> {
            let pc = new_pc(cfg).await?;
            let r: LinkResult<Self> = async {
                let init = RTCDataChannelInit {
                    ordered: Some(true),
                    ..Default::default()
                };
                let dc = pc
                    .create_data_channel("guide", Some(init))
                    .await
                    .map_err(|_| RouteReason::ConnectFailed)?;
                let w = wire(&dc, cfg).await;
                let offer = pc.create_offer(None).await.map_err(|_| RouteReason::ConnectFailed)?;
                pc.set_local_description(offer)
                    .await
                    .map_err(|_| RouteReason::ConnectFailed)?;
                wait_gathered(&pc, deadline).await?;
                let local = pc.local_description().await.ok_or(RouteReason::ConnectFailed)?;
                sig.tx
                    .send(SignalMsg {
                        kind: guide_contracts::events::RTC_OFFER.into(),
                        data: sdp_json(&local),
                    })
                    .map_err(|_| RouteReason::ConnectFailed)?;
                let ans = signal_until(&pc, sig, guide_contracts::events::RTC_ANSWER, deadline).await?;
                let ans: RTCSessionDescription = serde_json::from_value(ans).map_err(|_| RouteReason::ConnectFailed)?;
                pc.set_remote_description(ans)
                    .await
                    .map_err(|_| RouteReason::ConnectFailed)?;
                wait_open(&pc, sig, &w.open, deadline).await?;
                check_pair(&pc, cfg, deadline, &mut ev).await?;
                Ok(Self {
                    pc: pc.clone(),
                    dc,
                    inbox: w.inbox,
                    low: w.low,
                    closed: w.closed,
                    evidence: ev,
                })
            }
            .await;
            if r.is_err() {
                let _ = bounded(pc.close()).await;
            }
            r
        }

        /// Recipient: answer `offer` (the `data` of an `rtc.offer`), wait for the channel, verify the pair.
        pub async fn answer(
            cfg: &P2pConfig,
            sig: &mut SignalPort,
            offer: Value,
            deadline: Instant,
            mut ev: DirectEvidence,
        ) -> LinkResult<Self> {
            let pc = new_pc(cfg).await?;
            let r: LinkResult<Self> = async {
            let (dc_tx, mut dc_rx) = mpsc::unbounded_channel();
            pc.on_data_channel(Box::new(move |dc| {
                let _ = dc_tx.send(dc);
                Box::pin(async {})
            }));
            let offer: RTCSessionDescription = serde_json::from_value(offer).map_err(|_| RouteReason::ConnectFailed)?;
            pc.set_remote_description(offer).await.map_err(|_| RouteReason::ConnectFailed)?;
            let ans = pc.create_answer(None).await.map_err(|_| RouteReason::ConnectFailed)?;
            pc.set_local_description(ans).await.map_err(|_| RouteReason::ConnectFailed)?;
            wait_gathered(&pc, deadline).await?;
            let local = pc.local_description().await.ok_or(RouteReason::ConnectFailed)?;
            sig.tx.send(SignalMsg { kind: guide_contracts::events::RTC_ANSWER.into(), data: sdp_json(&local) }).map_err(|_| RouteReason::ConnectFailed)?;
            let dc = loop {
                tokio::select! {
                    d = dc_rx.recv() => break d.ok_or(RouteReason::ConnectFailed)?,
                    m = sig.rx.recv() => match m {
                        Some(m) if m.kind == guide_contracts::events::RTC_ICE => {
                            if let Ok(c) = serde_json::from_value::<RTCIceCandidateInit>(m.data) { let _ = pc.add_ice_candidate(c).await; }
                        }
                        _ => return Err(RouteReason::ConnectFailed),
                    },
                    _ = tokio::time::sleep_until(deadline.into()) => return Err(RouteReason::ConnectFailed),
                }
            };
            if dc.label() != "guide" || !dc.ordered() || dc.max_retransmits().is_some() || dc.max_packet_lifetime().is_some() {
                return Err(RouteReason::ConnectFailed);
            }
            let w = wire(&dc, cfg).await;
            if dc.ready_state() != webrtc::data_channel::data_channel_state::RTCDataChannelState::Open {
                wait_open(&pc, sig, &w.open, deadline).await?;
            }
            check_pair(&pc, cfg, deadline, &mut ev).await?;
            Ok(Self { pc: pc.clone(), dc, inbox: w.inbox, low: w.low, closed: w.closed, evidence: ev })
        }
        .await;
            if r.is_err() {
                let _ = bounded(pc.close()).await;
            }
            r
        }

        pub(super) async fn send_raw(&self, b: &Bytes) -> LinkResult<()> {
            // A vanished peer can leave the SCTP write pending forever (T05 field run): bound it.
            match tokio::time::timeout(Duration::from_secs(guide_contracts::DIRECT_STALL_SECS), self.dc.send(b)).await {
                Ok(Ok(_)) => Ok(()),
                _ => Err(RouteReason::ProgressTimeout),
            }
        }

        pub async fn send_frame(&self, f: &Frame) -> LinkResult<()> {
            self.send_raw(&f.encode()).await
        }

        /// Next decoded frame within `timeout`. Malformed frames are an error (caller aborts).
        pub async fn recv_frame(&mut self, timeout: Duration) -> LinkResult<std::result::Result<Frame, FrameError>> {
            match tokio::time::timeout(timeout, self.inbox.recv()).await {
                Ok(Some(b)) => Ok(Frame::decode(&b)),
                Ok(None) => Err(RouteReason::ProgressTimeout),
                Err(_) => Err(RouteReason::ProgressTimeout),
            }
        }

        pub async fn buffered(&self) -> usize {
            bounded(self.dc.buffered_amount()).await.unwrap_or(usize::MAX)
        }

        /// Fill channel/ICE counters into the evidence.
        pub async fn collect_counters(&mut self) {
            let Some(stats) = bounded(self.pc.get_stats()).await else {
                return;
            };
            for r in stats.reports.values() {
                match r {
                    StatsReportType::DataChannel(d) => {
                        self.evidence.channel_bytes_sent += d.bytes_sent as u64;
                        self.evidence.channel_bytes_received += d.bytes_received as u64;
                    }
                    // webrtc-rs leaves the pair's byte counters at 0; the ICE agent's transport
                    // counters cover the same (single, selected) pair.
                    StatsReportType::Transport(t) => {
                        self.evidence.ice_bytes_sent = self.evidence.ice_bytes_sent.max(t.bytes_sent as u64);
                        self.evidence.ice_bytes_received =
                            self.evidence.ice_bytes_received.max(t.bytes_received as u64);
                    }
                    _ => {}
                }
            }
        }

        pub async fn close(&self) {
            // Give queued frames (final ACK/ABORT) a moment to leave before tearing down.
            let until = Instant::now() + Duration::from_secs(2);
            while self.buffered().await > 0 && Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = bounded(self.pc.close()).await;
        }

        pub fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        /// `bufferedAmountLow` within `limit`.
        pub(super) async fn wait_low(&self, limit: Duration) -> bool {
            tokio::time::timeout(limit, self.low.notified()).await.is_ok()
        }

        /// Tear down at once, without draining queued frames (T05B: the sender's own side goes away).
        pub async fn drop_now(&self) {
            let _ = bounded(self.pc.close()).await;
        }

        /// An ABORT send that does not borrow the link (the caller may still hold it mutably).
        pub fn abort_sender(&self, f: Frame) -> impl std::future::Future<Output = ()> + Send + use<> {
            let dc = self.dc.clone();
            async move {
                let _ = bounded(dc.send(&f.encode())).await;
            }
        }
    }

    async fn wait_open(
        pc: &RTCPeerConnection,
        sig: &mut SignalPort,
        open: &Notify,
        deadline: Instant,
    ) -> LinkResult<()> {
        loop {
            tokio::select! {
                _ = open.notified() => return Ok(()),
                m = sig.rx.recv() => match m {
                    Some(m) if m.kind == guide_contracts::events::RTC_ICE => {
                        if let Ok(c) = serde_json::from_value::<RTCIceCandidateInit>(m.data) { let _ = pc.add_ice_candidate(c).await; }
                    }
                    _ => return Err(RouteReason::ConnectFailed),
                },
                _ = tokio::time::sleep_until(deadline.into()) => return Err(RouteReason::ConnectFailed),
            }
        }
    }
}

/// Without the `p2p` feature (mobile, ADR 0011) there is no WebRTC engine: `Link` cannot be
/// built, so every direct-path code path is statically unreachable and transfers stay on TCP.
#[cfg(not(feature = "p2p"))]
mod off {
    use super::*;

    pub struct Link {
        pub evidence: DirectEvidence,
        never: std::convert::Infallible,
    }

    impl Link {
        pub async fn offer(_: &P2pConfig, _: &mut SignalPort, _: Instant, _: DirectEvidence) -> LinkResult<Self> {
            Err(RouteReason::ConnectFailed)
        }
        pub async fn answer(
            _: &P2pConfig,
            _: &mut SignalPort,
            _: Value,
            _: Instant,
            _: DirectEvidence,
        ) -> LinkResult<Self> {
            Err(RouteReason::ConnectFailed)
        }
        pub async fn send_frame(&self, _: &Frame) -> LinkResult<()> {
            match self.never {}
        }
        pub async fn recv_frame(&mut self, _: Duration) -> LinkResult<std::result::Result<Frame, FrameError>> {
            match self.never {}
        }
        pub async fn buffered(&self) -> usize {
            match self.never {}
        }
        pub async fn collect_counters(&mut self) {
            match self.never {}
        }
        pub async fn close(&self) {
            match self.never {}
        }
        pub async fn drop_now(&self) {
            match self.never {}
        }
        pub(super) async fn send_raw(&self, _: &Bytes) -> LinkResult<()> {
            match self.never {}
        }
        pub(super) async fn wait_low(&self, _: Duration) -> bool {
            match self.never {}
        }
        #[allow(unreachable_code)]
        pub fn abort_sender(&self, _: Frame) -> impl std::future::Future<Output = ()> + Send + use<> {
            let never = self.never;
            async move { match never {} }
        }
        pub fn is_closed(&self) -> bool {
            match self.never {}
        }
    }
}
#[cfg(not(feature = "p2p"))]
pub use off::Link;

// ------------------------------------------------------------------ sender stream

/// Abort codes carried in an ABORT frame's `offset`.
pub mod abort {
    pub const STOP: u32 = 1;
    pub const BAD_FRAME: u32 = 2;
    pub const VERIFY_FAILED: u32 = 3;
    pub const PERMIT_LOST: u32 = 4;
}

/// Wait for the recipient's READY (it posted DIRECT_READY and holds its permit).
/// Returns the first chunk the recipient still needs.
pub async fn await_ready(link: &mut Link, transfer_id: Uuid, deadline: Instant) -> LinkResult<u64> {
    let left = deadline.saturating_duration_since(Instant::now());
    match link.recv_frame(left).await.map_err(|_| RouteReason::ConnectFailed)? {
        Ok(f) if f.ty == FrameType::Ready && f.transfer_id == transfer_id && f.chunk_index >= 1 => Ok(f.chunk_index),
        _ => Err(RouteReason::ConnectFailed),
    }
}

/// Stream `chunks` (`start..=chunk_count`) with ≤`max_window` unacked chunks, `bufferedAmount`
/// high/low water marks and an adaptive window. `read` returns the sealed spool chunk.
/// `lost` is set when the permit could not be renewed (or the transfer was cancelled).
pub async fn send_stream(
    link: &mut Link,
    cfg: &P2pConfig,
    transfer_id: Uuid,
    chunks: std::ops::RangeInclusive<u64>,
    mut read: impl FnMut(u64) -> crate::error::Result<Vec<u8>>,
    lost: &AtomicBool,
    mut on_ack: impl FnMut(u64, u64),
) -> LinkResult<()> {
    let (start, chunk_count) = (*chunks.start(), *chunks.end());
    let mut next = start;
    let mut acked = start - 1;
    let mut window = cfg.max_window.max(1);
    let mut min_window = window;
    let mut sent_at: HashMap<u64, Instant> = HashMap::new();
    let mut min_rtt: Option<Duration> = None;
    let mut good = 0usize;
    let mut pressure = false;
    let mut frames = 0u64;
    let stop = |link: &Link, code| {
        let f = Frame::control(FrameType::Abort, transfer_id, 0, code);
        link.abort_sender(f)
    };
    while acked < chunk_count {
        if lost.load(Ordering::SeqCst) || link.is_closed() {
            stop(link, abort::PERMIT_LOST).await;
            return Err(RouteReason::ProgressTimeout);
        }
        while next <= chunk_count && ((next - acked - 1) as usize) < window {
            let sealed = read(next).map_err(|_| RouteReason::ProgressTimeout)?;
            for fr in chunk_frames(transfer_id, next, &sealed) {
                if link.buffered().await > cfg.high_water {
                    pressure = true;
                    // Waiting for bufferedAmountLow counts against the no-progress limit.
                    if !link.wait_low(cfg.stall).await {
                        stop(link, abort::STOP).await;
                        return Err(RouteReason::ProgressTimeout);
                    }
                }
                link.send_raw(&fr).await?;
                frames += 1;
            }
            sent_at.insert(next, Instant::now());
            next += 1;
        }
        let f = match link.recv_frame(cfg.stall).await? {
            Ok(f) => f,
            Err(_) => {
                stop(link, abort::BAD_FRAME).await;
                return Err(RouteReason::ProgressTimeout);
            }
        };
        match f.ty {
            FrameType::Ack if f.transfer_id == transfer_id && f.chunk_index == acked + 1 && f.chunk_index < next => {
                acked = f.chunk_index;
                on_ack(acked, chunk_count);
                if cfg
                    .test_drop_own_channel_after
                    .is_some_and(|n| acked >= n && acked < chunk_count)
                {
                    // The sender's own side goes away (T05B): close the connection, no Abort frame.
                    link.drop_now().await;
                    return Err(RouteReason::ProgressTimeout);
                }
                let rtt = sent_at.remove(&acked).map(|t| t.elapsed()).unwrap_or_default();
                let base = *min_rtt.get_or_insert(rtt);
                if rtt < base {
                    min_rtt = Some(rtt);
                }
                // Shrink on queueing delay or buffer pressure; grow back on a stable link.
                if pressure || rtt > base * 2 + Duration::from_millis(50) {
                    window = (window - 1).max(1);
                    good = 0;
                    pressure = false;
                } else {
                    good += 1;
                    if good >= 4 && window < cfg.max_window {
                        window += 1;
                        good = 0;
                    }
                }
                min_window = min_window.min(window);
            }
            FrameType::Abort => return Err(RouteReason::ProgressTimeout),
            _ => {
                stop(link, abort::BAD_FRAME).await;
                return Err(RouteReason::ProgressTimeout);
            }
        }
    }
    link.evidence.chunks = chunk_count + 1 - start;
    link.evidence.frames = frames;
    link.evidence.min_window = min_window;
    Ok(())
}

// ------------------------------------------------------------------ recipient source

/// `ChunkSource` over the DataChannel. READY is sent on the first fetch (it carries the first
/// needed chunk, so a resumed sidecar prefix is not sent again); fetching chunk `i` acks `i-1`,
/// which the `Opener` has verified and the sidecar has persisted. Call [`DirectChunks::finish`]
/// after `Opener::finish` to ack the last chunk.
pub struct DirectChunks<'a> {
    pub link: &'a mut Link,
    pub stall: Duration,
    pub transfer_id: Uuid,
    pub chunk_count: u64,
    pub size_bytes: u64,
    /// Set when the direct permit could not be renewed (or the transfer left DIRECT).
    pub lost: Arc<AtomicBool>,
    re: Option<Reassembler>,
    frames: u64,
}

impl<'a> DirectChunks<'a> {
    pub fn new(
        link: &'a mut Link,
        stall: Duration,
        transfer_id: Uuid,
        size_bytes: u64,
        chunk_count: u64,
        lost: Arc<AtomicBool>,
    ) -> Self {
        Self {
            link,
            stall,
            transfer_id,
            chunk_count,
            size_bytes,
            lost,
            re: None,
            frames: 0,
        }
    }

    async fn ready_or_ack(&mut self, n: u64) -> crate::error::Result<()> {
        let f = if self.re.is_none() {
            self.re = Some(Reassembler::new(self.transfer_id, self.size_bytes, self.chunk_count, n));
            Frame::control(FrameType::Ready, self.transfer_id, n, 0)
        } else {
            Frame::control(FrameType::Ack, self.transfer_id, n - 1, 0)
        };
        self.link
            .send_frame(&f)
            .await
            .map_err(|_| crate::error::ClientError::Network("doğrudan kanal kapandı".into()))
    }

    pub async fn fetch_chunk(&mut self, n: u64) -> crate::error::Result<Vec<u8>> {
        use crate::error::ClientError;
        if self.lost.load(Ordering::SeqCst) {
            let _ = self
                .link
                .send_frame(&Frame::control(
                    FrameType::Abort,
                    self.transfer_id,
                    0,
                    abort::PERMIT_LOST,
                ))
                .await;
            return Err(ClientError::State("doğrudan izin yenilenemedi".into()));
        }
        self.ready_or_ack(n).await?;
        loop {
            let f = self
                .link
                .recv_frame(self.stall)
                .await
                .map_err(|_| ClientError::Network("doğrudan kanalda ilerleme yok".into()))?;
            let f = match f {
                Ok(f) if f.ty == FrameType::Data => f,
                Ok(f) if f.ty == FrameType::Abort => {
                    return Err(ClientError::Network("gönderen doğrudan aktarımı durdurdu".into()));
                }
                _ => {
                    let _ = self
                        .link
                        .send_frame(&Frame::control(FrameType::Abort, self.transfer_id, 0, abort::BAD_FRAME))
                        .await;
                    return Err(ClientError::Network("bozuk doğrudan çerçeve".into()));
                }
            };
            self.frames += 1;
            match self.re.as_mut().expect("ready sent").push(&f) {
                Ok(Some((i, b))) if i == n => return Ok(b),
                Ok(Some(_)) => unreachable!("strict order"),
                Ok(None) => continue,
                Err(e) => {
                    let _ = self
                        .link
                        .send_frame(&Frame::control(FrameType::Abort, self.transfer_id, 0, abort::BAD_FRAME))
                        .await;
                    return Err(ClientError::Network(format!("doğrudan çerçeve reddedildi: {e}")));
                }
            }
        }
    }

    /// After full verification: READY (if nothing was fetched) and the final ACK.
    pub async fn finish(&mut self) -> crate::error::Result<()> {
        // READY(n+1) when everything came from the sidecar, else ACK(n).
        self.ready_or_ack(self.chunk_count + 1).await?;
        self.link.evidence.chunks = self.chunk_count;
        self.link.evidence.frames = self.frames;
        Ok(())
    }

    /// Tell the sender to stop (verification failed or permit lost).
    pub async fn abort(&mut self, code: u32) {
        let _ = self
            .link
            .send_frame(&Frame::control(FrameType::Abort, self.transfer_id, 0, code))
            .await;
    }
}

impl crate::recv::ChunkSource for DirectChunks<'_> {
    fn fetch(&mut self, n: u64) -> impl std::future::Future<Output = crate::error::Result<Vec<u8>>> + Send {
        self.fetch_chunk(n)
    }
}

/// `rtc.failed` payload.
pub fn failed_data(reason: RouteReason) -> Value {
    json!({ "reason": reason })
}

#[cfg(test)]
mod policy_filter_tests {
    use super::*;
    use guide_contracts::P2pPolicy;

    fn policy(list: &[&str]) -> P2pPolicy {
        P2pPolicy {
            allowed_cidrs: list.iter().map(|s| s.to_string()).collect(),
            allow_mdns: true,
            version: 3,
        }
    }

    #[test]
    fn policy_narrows_the_private_filter_and_never_widens_it() {
        let cfg = P2pConfig::default().apply_policy(&policy(&["10.20.0.0/16", "0.0.0.0/0"]));
        assert!(cfg.allow_mdns);
        assert!(cfg.admits("10.20.1.5".parse().unwrap()));
        // A /0 entry cannot widen P2P: public addresses are still refused by the private filter.
        assert!(cfg.admits("192.168.1.2".parse().unwrap()));
        assert!(!cfg.admits("8.8.8.8".parse().unwrap()));
        let narrow = P2pConfig::default().apply_policy(&policy(&["10.20.0.0/16"]));
        assert!(!narrow.admits("192.168.1.2".parse().unwrap()));
        assert!(!narrow.admits("10.21.0.1".parse().unwrap()));
        assert!(
            narrow.admits("::ffff:10.20.0.9".parse().unwrap()),
            "IPv4-mapped judged as IPv4"
        );
        // Loopback stays off unless the engine allows it, even when the policy lists it.
        let lo = P2pConfig::default().apply_policy(&policy(&["127.0.0.0/8"]));
        assert!(!lo.admits("127.0.0.1".parse().unwrap()));
        // Bad entries are dropped; an empty result admits nothing.
        let bad = P2pConfig::default().apply_policy(&policy(&["not-a-cidr"]));
        assert!(bad.allowed_cidrs.is_empty());
        assert!(!bad.admits("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn default_config_uses_the_adr_0006_private_list() {
        let cfg = P2pConfig::default();
        assert!(cfg.admits("172.16.4.4".parse().unwrap()));
        assert!(cfg.admits("fd00::1".parse().unwrap()));
        assert!(
            !cfg.admits("fe80::1".parse().unwrap()),
            "link-local is outside the ADR 0006 list"
        );
    }
}

#[cfg(test)]
mod tunnel_filter_tests {
    #[test]
    fn tunnel_and_overlay_interfaces_are_excluded() {
        for t in [
            "utun8",
            "tun0",
            "tap1",
            "wg0",
            "tailscale0",
            "zt5u4y",
            "ppp0",
            "ipsec0",
            "gif0",
            "proton0",
            "ipv6leakintrf0",
            // What webrtc-util reports for every interface on Windows.
            "",
            " ",
        ] {
            assert!(super::is_tunnel_interface(t), "{t}");
        }
        for l in [
            "en0",
            "en1",
            "eth0",
            "enp3s0",
            "wlan0",
            "lo0",
            "bridge100",
            "Ethernet",
            "Wi-Fi",
        ] {
            assert!(!super::is_tunnel_interface(l), "{l}");
        }
    }
}

#[cfg(test)]
mod parser_properties {
    use super::*;
    use proptest::prelude::*;

    const T: Uuid = Uuid::from_u128(7);

    proptest! {
        /// Any bytes: an error or a frame that encodes to the same bytes, never a panic.
        #[test]
        fn a_decoded_frame_is_exactly_its_bytes(
            head in proptest::collection::vec(any::<u8>(), 0..80),
            version in prop_oneof![Just(FRAME_VERSION), any::<u8>()],
            ty in 0u8..6,
        ) {
            let mut b = head;
            if b.len() > 1 {
                (b[0], b[1]) = (version, ty);
            }
            let b = Bytes::from(b);
            if let Ok(f) = Frame::decode(&b) {
                prop_assert_eq!(f.encode(), b);
            }
        }

        /// Frames as a hostile sender may cut, repeat and mislabel them: whatever comes out is a
        /// chunk of the right length in the right order, and nothing else is kept in memory.
        #[test]
        fn only_whole_chunks_in_order_come_out(
            size in 1u64..200,
            frames in proptest::collection::vec(
                (0u64..4, prop_oneof![Just(None), any::<u32>().prop_map(Some)], any::<bool>(), 0usize..220),
                0..60,
            ),
        ) {
            let want = sealed_len(size, 1);
            let mut r = Reassembler::new(T, size, 1, 1);
            let mut sent = vec![];
            let mut done = 0;
            for (index, offset, right_total, len) in frames {
                let data = Bytes::from(vec![len as u8; len]);
                let f = Frame {
                    ty: FrameType::Data,
                    transfer_id: T,
                    chunk_index: index,
                    offset: offset.unwrap_or(sent.len() as u32),
                    total_len: if right_total { want as u32 } else { len as u32 },
                    data: data.clone(),
                };
                match r.push(&f) {
                    Ok(out) => {
                        prop_assert_eq!(index, 1);
                        sent.extend_from_slice(&data);
                        prop_assert!(sent.len() <= want);
                        if let Some((i, chunk)) = out {
                            done += 1;
                            prop_assert_eq!((i, chunk.len()), (1, want));
                            prop_assert_eq!(&chunk, &sent);
                            sent.clear();
                        }
                    }
                    Err(_) => prop_assert_eq!(&r.buf, &sent, "a refused frame changes nothing"),
                }
            }
            prop_assert!(done <= 1);
        }

        /// The honest way through both parsers, for any chunk size and any first chunk.
        #[test]
        fn a_sent_chunk_arrives_whole(size in 1u64..3_000_000, pick in any::<u64>()) {
            let n = guide_contracts::chunk_count(size);
            let i = pick % n + 1;
            let sealed = vec![0x5a; sealed_len(size, i)];
            let mut r = Reassembler::new(T, size, n, i);
            let mut out = None;
            for b in chunk_frames(T, i, &sealed) {
                prop_assert!(out.is_none());
                out = r.push(&Frame::decode(&b).unwrap()).unwrap();
            }
            prop_assert_eq!(out, Some((i, sealed)));
        }
    }
}

#[cfg(test)]
mod selected_pair_tests {
    use super::*;

    #[test]
    fn the_selected_pair_is_read_or_refused() {
        let end = |kind: &str, ip: &str, port| PairEnd {
            kind: kind.into(),
            ip: ip.parse().unwrap(),
            port,
        };
        assert_eq!(
            parse_pair("(local) udp host 192.168.1.4:5000 <-> (remote) udp prflx fd00::1:6000"),
            Some((end("host", "192.168.1.4", 5000), end("prflx", "fd00::1", 6000)))
        );
        for bad in [
            "",
            "(local) udp host 192.168.1.4:5000",
            "(local) udp host 192.168.1.4:5000 <-> (remote) udp host ab12.local:6000",
            "(local) udp host 192.168.1.4:5000 <-> (remote) tcp host 192.168.1.5:6000",
            // webrtc appends a related address to the port without a separator.
            "(local) udp host 192.168.1.4:5000 <-> (remote) udp srflx 192.168.1.5:600010.0.0.1",
            "(local) udp host 192.168.1.4:5000 <-> (remote) udp srflx 192.168.1.5:6000fe80::1",
        ] {
            assert_eq!(parse_pair(bad), None, "{bad}");
        }
    }
}
