//! High-level client facade: the entry points a CLI or desktop GUI calls.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use guide_contracts::*;
use guide_crypto::DeviceKeys;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::api::{ApiClient, Direction};
use crate::error::{ClientError, PendingTrust, Result};
use crate::fsutil::now_rfc3339;
use crate::journal::{Journal, JournalEntry, Stage};
use crate::keystore::{
    ITEM_DEVICE_KEYS, ITEM_DEVICE_KEYS_PREVIOUS, ITEM_ENROLLMENT_ID, ITEM_POLL_SECRET, ITEM_REFRESH, ITEM_TLS_CSR_NEXT,
    ITEM_TLS_KEY, ITEM_TLS_KEY_NEXT, KeyStore,
};
use crate::localstore::{
    LocalDirection, LocalRecord, LocalState, LocalStore, ReceiptCheck, Recovery, SenderTrust, StoredMessage,
    TransferMeta, later, set_aside_copies,
};
use crate::messaging::{self, Approvals, Me, Peers, SyncReport};
use crate::profile::{Config, Profile, TrustDecision, TrustStatus, TrustStore};
use crate::publish;
use crate::recv::{self, ChunkSource};
use crate::spool;
use crate::{backoff, tls, ws};

mod direct;
use direct::DirectOutcome;

/// States in which a transfer still needs attention.
const OPEN_STATES: [TransferState; 6] = [
    TransferState::Preparing,
    TransferState::Negotiating,
    TransferState::Direct,
    TransferState::Uploading,
    TransferState::Queued,
    TransferState::Downloading,
];
/// New download permits a receive asks for after losing one (a network gap longer than a permit).
const LEASE_RETRIES: u32 = 3;
/// Unfinished uploads are tried again after this long while the connection itself stays up.
const UPLOAD_RETRY: Duration = Duration::from_secs(30);
/// Delivery and read hints arriving within this time lead to one receipts request per conversation.
const RECEIPT_GATHER: Duration = Duration::from_secs(1);
/// A certificate renewal that did not succeed is tried again after this long.
const RENEWAL_RETRY_SECS: i64 = 24 * 3600;

/// Progress/lifecycle events for UIs.
// `DirectPath` carries the evidence by value: boxing it would change the public enum that
// guide-desktop matches on (outside this crate's owner).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Progress {
    Sealing {
        transfer_id: Uuid,
        done: u64,
        total: u64,
    },
    Uploading {
        transfer_id: Uuid,
        done: u64,
        total: u64,
    },
    Downloading {
        transfer_id: Uuid,
        done: u64,
        total: u64,
    },
    State {
        transfer_id: Uuid,
        state: TransferState,
        route: Route,
    },
    RouteFallback {
        transfer_id: Uuid,
        reason: RouteReason,
    },
    Published {
        transfer_id: Uuid,
        path: PathBuf,
    },
    ReceiptSent {
        transfer_id: Uuid,
    },
    /// "Kaydedildi, teslim onayı alınamadı"
    ReceiptPending {
        transfer_id: Uuid,
        error: String,
    },
    Event {
        kind: String,
        transfer_id: Option<Uuid>,
    },
    Reconnecting {
        attempt: u32,
        delay_ms: u64,
    },
    /// Auto-accept/receive failed; not retried automatically for verification errors.
    ReceiveFailed {
        transfer_id: Uuid,
        code: String,
        suggestion: &'static str,
    },
    /// Send started: the transfer id is known before sealing/upload begins.
    SendStarted {
        transfer_id: Uuid,
        file_name: String,
        recipient: String,
    },
    /// Inbound messages verified, stored locally and acked.
    MessagesSynced {
        new: Vec<Uuid>,
        conversations: Vec<Uuid>,
        failed: usize,
    },
    MessageSent {
        conversation_id: Uuid,
        message_id: Uuid,
    },
    /// Delivery or read state of own messages in a conversation changed (`receipts` pulled). The
    /// change is already in the local store: show [`Guide::conversation_messages`] again, no sync.
    ReceiptsChanged {
        conversation_id: Uuid,
    },
    /// A conversation's membership/title changed (realtime hint).
    ConversationChanged {
        conversation_id: Option<Uuid>,
    },
    /// Direct (P2P) attempt finished: selected ICE pair and channel counters (T04 evidence).
    /// `outcome` is `DELIVERED_DIRECT` or the fallback reason.
    DirectPath {
        evidence: crate::p2p::DirectEvidence,
    },
}

pub type ProgressSink = Arc<dyn Fn(&Progress) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct ReceiveOutcome {
    pub transfer_id: Uuid,
    pub path: PathBuf,
    pub receipt_sent: bool,
    pub status: &'static str,
    /// How the sender's key compared with the trust store. `None`: saved by an earlier run.
    pub sender_trust: Option<SenderTrust>,
    /// Something the user should know although the file is saved ([`publish::UNMARKED`]).
    pub warning: Option<&'static str>,
}

/// Result of [`Guide::share_file_in_conversation`].
#[derive(Debug, Clone)]
pub struct SharedFile {
    pub message: StoredMessage,
    /// Devices the file did not reach; their transfers were cancelled.
    pub missed: Vec<DirectoryEntry>,
}

/// A transfer for this device as the inbox shows it.
#[derive(Debug, Clone)]
pub struct IncomingTransfer {
    pub view: TransferView,
    /// How the sending device stands in the local records, before anything is downloaded. By device
    /// and person only; [`Guide::incoming_trust`] compares the key itself.
    pub sender_trust: SenderTrust,
}

pub struct Guide {
    pub profile: Profile,
    pub config: Config,
    store: Arc<dyn KeyStore>,
    pub api: Arc<ApiClient>,
    tls: Arc<rustls::ClientConfig>,
    /// Built-in WebRTC engine (`with_p2p`).
    p2p: Option<crate::p2p::P2pConfig>,
    hub: Arc<direct::SignalHub>,
    progress: ProgressSink,
    journal_lock: Mutex<()>,
    failed: std::sync::Mutex<std::collections::HashSet<Uuid>>,
    local: std::sync::Mutex<Option<Arc<LocalStore>>>,
    read_setting: std::sync::Mutex<Option<ReadReceiptsSetting>>,
    msg_lock: Mutex<()>,
    clock_offset: i64,
}

/// A prepared outgoing transfer: created on the edge (id known), not yet sealed/uploaded.
#[derive(Debug, Clone)]
pub struct SendHandle {
    pub transfer: TransferView,
    pub file_name: String,
    path: PathBuf,
    to: DirectoryEntry,
}

/// Aborts the renewal when dropped: an early return or a cancelled receive must not keep the lease.
struct LeaseRenewal(tokio::task::JoinHandle<()>);

impl Drop for LeaseRenewal {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A permit kept alive while it is used.
struct HeldLease {
    lease: Arc<Mutex<LeaseView>>,
    lost: Arc<AtomicBool>,
    renew: LeaseRenewal,
}

impl HeldLease {
    /// Stop renewing. No renewal is under way afterwards, so the edge can let the permit run out.
    async fn stop(&mut self) {
        self.renew.0.abort();
        let _ = (&mut self.renew.0).await;
    }
}

/// One driver per outgoing transfer in this process, by spool directory: a send, `resume` and
/// `watch` after a reconnect may all want to upload the same chunks.
static DRIVERS: std::sync::Mutex<std::collections::BTreeMap<PathBuf, Arc<Mutex<()>>>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn driver_of(spool: &Path) -> Arc<Mutex<()>> {
    let mut all = DRIVERS.lock().unwrap_or_else(|p| p.into_inner());
    all.retain(|_, d| Arc::strong_count(d) > 1);
    all.entry(spool.to_owned()).or_default().clone()
}

/// The refresh token in the key store. The edge has already replaced the old one, so a token that
/// could not be written is kept here and written as soon as the key store works again.
#[derive(Clone)]
pub(crate) struct RefreshToken {
    store: Arc<dyn KeyStore>,
    unsaved: Arc<std::sync::Mutex<Option<String>>>,
}

impl RefreshToken {
    pub(crate) fn new(store: Arc<dyn KeyStore>) -> Self {
        Self {
            store,
            unsaved: Default::default(),
        }
    }

    pub(crate) fn save(&self, token: Option<&str>) {
        *self.unsaved.lock().unwrap_or_else(|p| p.into_inner()) = token.map(str::to_owned);
        match token {
            None => {
                let _ = self.store.delete(ITEM_REFRESH);
            }
            Some(_) if self.flush() => {}
            Some(_) => {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let me = self.clone();
                    rt.spawn(async move {
                        for wait in [1, 5, 30, 120, 300] {
                            tokio::time::sleep(Duration::from_secs(wait)).await;
                            if me.flush() {
                                return;
                            }
                        }
                    });
                }
            }
        }
    }

    /// Write what is still unwritten. `false`: the key store refused it again.
    fn flush(&self) -> bool {
        let mut unsaved = self.unsaved.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(t) = unsaved.as_deref() {
            if self.store.put(ITEM_REFRESH, t.as_bytes()).is_err() {
                return false;
            }
            *unsaved = None;
        }
        true
    }

    pub(crate) fn load(&self) -> Option<String> {
        self.flush();
        if let Some(t) = &*self.unsaved.lock().unwrap_or_else(|p| p.into_inner()) {
            return Some(t.clone());
        }
        let b = self.store.get(ITEM_REFRESH).ok().flatten()?;
        String::from_utf8(b.to_vec()).ok()
    }
}

/// Receive work that `watch` runs next to its event pump, one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Work {
    /// Finish a journaled receive.
    Resume(Uuid),
    /// Auto-accept a queued transfer.
    Receive(Uuid),
}

struct Job<'a> {
    /// Needs the event pump for signaling, so it ends with the connection.
    direct: bool,
    run: std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
}

/// Await `f` while the running job keeps making progress: the job may hold a lock `f` needs.
async fn alongside<T>(job: &mut Option<Job<'_>>, f: impl Future<Output = T>) -> T {
    let mut f = std::pin::pin!(f);
    loop {
        tokio::select! {
            r = &mut f => return r,
            _ = async { job.as_mut().expect("guarded").run.as_mut().await }, if job.is_some() => *job = None,
        }
    }
}

/// The edge will never accept this receipt: the transfer is closed or already has another one.
fn receipt_is_final(e: &ClientError) -> bool {
    e.is_permanent_transfer_error() || e.is_api_code("terminal") || e.is_api_code("receipt_exists")
}

/// The transfers of a file share in progress, on disk until its message is sent. A share cut short
/// (process ended, task aborted) leaves the marker behind, and so does one whose message may or may
/// not have arrived; `close_cut_shares` settles both.
struct ShareMarker {
    path: PathBuf,
    share: ShareOnDisk,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ShareOnDisk {
    pid: u32,
    ids: Vec<Uuid>,
    /// `None`: written up to v0.1.1, which kept nothing but the transfers.
    #[serde(default)]
    conversation: Option<Uuid>,
    /// Our newest message in the conversation before this one.
    #[serde(default)]
    before: Option<Uuid>,
    /// The message naming the transfers, written before it is sent.
    #[serde(default)]
    message: Option<SealedMessage>,
}

/// What became of the message of a file share.
enum ShareFate {
    /// The edge has it, so its transfers belong to a chat. With the local copy, if there is one.
    Sent(Option<Box<StoredMessage>>),
    Unsent,
    Unknown,
}

/// Shares running in this process.
static SHARES: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

impl ShareMarker {
    fn new(tmp: &Path, conversation: Uuid, before: Option<Uuid>) -> Self {
        let path = tmp.join(format!("share-{}.json", Uuid::new_v4()));
        SHARES.lock().unwrap().push(path.clone());
        let share = ShareOnDisk {
            pid: std::process::id(),
            ids: vec![],
            conversation: Some(conversation),
            before,
            message: None,
        };
        Self { path, share }
    }

    fn add(&mut self, id: Uuid) -> Result<()> {
        self.share.ids.push(id);
        self.write()
    }

    /// `message` is about to go out.
    fn sending(&mut self, message: &SealedMessage) -> Result<()> {
        self.share.message = Some(message.clone());
        self.write()
    }

    fn write(&self) -> Result<()> {
        let json = serde_json::to_vec(&self.share).map_err(|e| ClientError::Other(e.to_string()))?;
        Ok(crate::fsutil::write_atomic(&self.path, &json)?)
    }

    fn finish(self) {
        let _ = std::fs::remove_file(&self.path);
    }

    /// A marker nobody works on any more.
    fn cut_short(path: &Path) -> Option<ShareOnDisk> {
        let m: ShareOnDisk = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        let running = if m.pid == std::process::id() {
            SHARES.lock().unwrap().iter().any(|p| p == path)
        } else {
            process_alive(m.pid)
        };
        (!running).then_some(m)
    }
}

impl Drop for ShareMarker {
    fn drop(&mut self) {
        SHARES.lock().unwrap().retain(|p| *p != self.path);
    }
}

/// The edge may have done what was asked although this came back.
fn answer_lost(e: &ClientError) -> bool {
    matches!(e, ClientError::Network(_) | ClientError::Decode(_)) || e.status().is_some_and(|s| s >= 500)
}

/// The local copy of a message this device sent. `counts`: devices that have it, and all of them.
fn sent_message(
    h: &MessageHeader,
    plain: MessagePlain,
    keys: &DeviceKeys,
    received_at: String,
    counts: (u64, u64),
) -> StoredMessage {
    StoredMessage {
        message_id: h.message_id,
        conversation_id: h.conversation_id,
        sender_user_id: h.sender_user_id,
        sender_device_id: h.sender_device_id,
        sent_at: h.sent_at.clone(),
        received_at,
        text: plain.text,
        reply_to: plain.reply_to,
        transfer_ids: plain.transfer_ids,
        outgoing: true,
        sender_trust: SenderTrust::Known,
        sender_fingerprint: Some(keys.fingerprint()),
        delivered_devices: counts.0,
        recipient_devices: counts.1,
        read_users: 0,
        recipient_users: 0,
    }
}

/// Whether a failed send says something about that device only, so the others are worth trying.
fn concerns_one_device(e: &ClientError) -> bool {
    matches!(e, ClientError::State(_)) || (matches!(e, ClientError::Api { .. }) && e.status() != Some(401))
}

/// A conversation with its locally tracked unread count.
#[derive(Debug, Clone)]
pub struct ChatSummary {
    pub view: ConversationView,
    pub unread: u64,
    pub last_text: Option<String>,
}

impl Guide {
    // ------------------------------------------------------------ setup (no network)

    /// Write config.json after validating the CA file.
    pub fn init(profile: &Profile, edge_url: &str, ca_path: &Path) -> Result<Config> {
        let url =
            reqwest::Url::parse(edge_url).map_err(|e| ClientError::Profile(format!("sunucu adresi geçersiz: {e}")))?;
        if url.scheme() != "https" {
            return Err(ClientError::Profile("sunucu adresi https:// ile başlamalı".into()));
        }
        let ca_abs = ca_path
            .canonicalize()
            .map_err(|_| ClientError::Profile("CA dosyası bulunamadı".into()))?;
        tls::load_ca(&std::fs::read(&ca_abs)?)?;
        let mut cfg = profile.load_config().unwrap_or(Config {
            edge_url: String::new(),
            ca_path: PathBuf::new(),
            username: None,
            user_id: None,
            device_id: None,
            key_version: 1,
            device_fingerprint: None,
        });
        cfg.edge_url = edge_url.trim_end_matches('/').to_owned();
        cfg.ca_path = ca_abs;
        profile.save_config(&cfg)?;
        Ok(cfg)
    }

    /// Generate the device TLS key in the KeyStore (once) and write the CSR file.
    /// The CSR must be signed by the institution CA (`pki:issue-device` or the CA tool),
    /// then imported with [`Guide::import_cert`].
    pub fn ensure_tls_csr(profile: &Profile, store: &dyn KeyStore) -> Result<PathBuf> {
        let csr_path = profile.csr_path();
        if store.get(ITEM_TLS_KEY)?.is_some() && csr_path.exists() {
            return Ok(csr_path);
        }
        let (key, csr) = tls::generate_tls_key_and_csr(&format!("guide-device-{}", profile.name))?;
        store.put(ITEM_TLS_KEY, &key)?;
        crate::fsutil::write_atomic(&csr_path, csr.as_bytes())?;
        Ok(csr_path)
    }

    /// Import the signed device certificate; checks it pairs with the stored key.
    pub fn import_cert(profile: &Profile, store: &dyn KeyStore, cert_file: &Path) -> Result<String> {
        let cfg = profile.load_config()?;
        let pem = std::fs::read(cert_file)?;
        let key = store
            .get(ITEM_TLS_KEY)?
            .ok_or_else(|| ClientError::Tls("TLS anahtarı yok; önce `guide csr`".into()))?;
        let ca = std::fs::read(&cfg.ca_path)?;
        tls::client_config(&ca, Some((&pem, &key)))?;
        crate::fsutil::write_atomic(&profile.cert_path(), &pem)?;
        tls::cert_fingerprint(&pem)
    }

    // ------------------------------------------------------------ open

    pub async fn open(profile: Profile, store: Arc<dyn KeyStore>) -> Result<Self> {
        let config = profile.load_config()?;
        let ca = std::fs::read(&config.ca_path).map_err(|_| ClientError::Profile("CA dosyası okunamadı".into()))?;
        let cert = std::fs::read(profile.cert_path()).ok();
        Self::promote_renewal_candidate(&ca, cert.as_deref(), store.as_ref())?;
        // v0.1.0 kept a revoked device's keys here; nothing reads them. Failing to remove them must
        // not keep the profile from opening.
        let _ = store.delete(ITEM_DEVICE_KEYS_PREVIOUS);
        let key = store.get(ITEM_TLS_KEY)?;
        let tls = match (&cert, &key) {
            (Some(c), Some(k)) => tls::client_config(&ca, Some((c, k)))?,
            _ => tls::client_config(&ca, None)?,
        };
        let api = Self::build_api(&config, &store, tls.clone()).await?;
        let cert_ends = cert
            .as_deref()
            .and_then(|c| tls::cert_life(c).ok())
            .map(|l| l.not_after);
        let api = api.with_cert_end(cert_ends);
        Ok(Self {
            profile,
            config,
            store,
            api: Arc::new(api),
            tls,
            p2p: None,
            hub: Default::default(),
            progress: Arc::new(|_| {}),
            journal_lock: Mutex::new(()),
            failed: Default::default(),
            local: Default::default(),
            read_setting: Default::default(),
            msg_lock: Mutex::new(()),
            clock_offset: 0,
        })
    }

    /// Crash recovery for [`Guide::renew_certificate`]: the installed certificate pairs with the
    /// candidate key, not the current one → the candidate becomes the current key.
    pub(crate) fn promote_renewal_candidate(ca: &[u8], cert: Option<&[u8]>, store: &dyn KeyStore) -> Result<()> {
        let (Some(cert), Some(next)) = (cert, store.get(ITEM_TLS_KEY_NEXT)?) else {
            return Ok(());
        };
        let current_ok = store
            .get(ITEM_TLS_KEY)?
            .is_some_and(|k| tls::client_config(ca, Some((cert, &k))).is_ok());
        if current_ok {
            // With its CSR the candidate is a pending renewal whose response may have been lost
            // (ADR 0008): keep it for `recover_renewal`. Without one it is a stale leftover.
            if store.get(ITEM_TLS_CSR_NEXT)?.is_none() {
                store.delete(ITEM_TLS_KEY_NEXT)?;
            }
        } else if tls::client_config(ca, Some((cert, &next))).is_ok() {
            store.put(ITEM_TLS_KEY, &next)?;
            store.delete(ITEM_TLS_KEY_NEXT)?;
            store.delete(ITEM_TLS_CSR_NEXT)?;
        }
        Ok(())
    }

    async fn build_api(
        config: &Config,
        store: &Arc<dyn KeyStore>,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<ApiClient> {
        let sink = RefreshToken::new(store.clone());
        let source = sink.clone();
        let api = ApiClient::new(&config.edge_url, tls.clone())?
            .with_refresh_sink(Arc::new(move |rt: Option<&str>| sink.save(rt)))
            .with_refresh_source(Arc::new(move || source.load()));
        if let Some(rt) = store.get(ITEM_REFRESH)?
            && let Ok(s) = std::str::from_utf8(&rt)
        {
            api.set_refresh_token(s.to_owned()).await;
        }
        Ok(api)
    }

    /// Rebuild the TLS config and API client from the profile (after a certificate change).
    async fn reload_tls(&mut self) -> Result<()> {
        let ca = std::fs::read(&self.config.ca_path)?;
        let cert = std::fs::read(self.profile.cert_path())?;
        let key = self
            .store
            .get(ITEM_TLS_KEY)?
            .ok_or_else(|| ClientError::Tls("TLS anahtarı yok".into()))?;
        self.tls = tls::client_config(&ca, Some((&cert, &key)))?;
        let api = Self::build_api(&self.config, &self.store, self.tls.clone()).await?;
        let cert_ends = tls::cert_life(&cert).ok().map(|l| l.not_after);
        self.api = Arc::new(api.with_cert_end(cert_ends));
        Ok(())
    }

    /// Current TLS client configuration (CA roots + device certificate), e.g. for a raw WS.
    pub fn tls_config(&self) -> Arc<rustls::ClientConfig> {
        self.tls.clone()
    }

    pub fn with_progress(mut self, p: ProgressSink) -> Self {
        self.progress = p;
        self
    }

    /// Tests: shift the clock that decides whether the certificate is due for renewal.
    #[doc(hidden)]
    pub fn with_clock_offset(mut self, seconds: i64) -> Self {
        self.clock_offset = seconds;
        self
    }

    /// Enable the built-in WebRTC direct path (sender and, under `watch --auto-accept`, recipient).
    pub fn with_p2p(mut self, cfg: crate::p2p::P2pConfig) -> Self {
        self.p2p = Some(cfg);
        self
    }

    fn emit(&self, p: Progress) {
        (self.progress)(&p)
    }

    pub fn keystore_name(&self) -> &'static str {
        self.store.describe()
    }

    fn keys(&self) -> Result<DeviceKeys> {
        let b = self
            .store
            .get(ITEM_DEVICE_KEYS)?
            .ok_or_else(|| ClientError::Profile("cihaz anahtarı yok; önce `guide enroll`".into()))?;
        Ok(DeviceKeys::from_pkcs8_bundle(&b)?)
    }

    fn my_device(&self) -> Result<Uuid> {
        self.config
            .device_id
            .ok_or_else(|| ClientError::Profile("cihaz kimliği bilinmiyor; `guide whoami` çalıştırın".into()))
    }

    pub fn device_fingerprint(&self) -> Result<String> {
        Ok(self.keys()?.fingerprint())
    }

    // ------------------------------------------------------------ identity

    /// Device enrollment. Keys are generated on the device and stored only in the KeyStore.
    pub async fn enroll(
        &mut self,
        code: &str,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> Result<serde_json::Value> {
        let cert = std::fs::read(self.profile.cert_path())
            .map_err(|_| ClientError::Tls("cihaz sertifikası yok; `guide csr` ve `guide import-cert`".into()))?;
        let cert_fp = tls::cert_fingerprint(&cert)?;
        self.enroll_bound(code, username, password, device_name, &cert_fp, None)
            .await
    }

    async fn ensure_device_keys(&self) -> Result<DeviceKeys> {
        match self.store.get(ITEM_DEVICE_KEYS)? {
            Some(b) => Ok(DeviceKeys::from_pkcs8_bundle(&b)?),
            None => {
                let k = tokio::task::spawn_blocking(DeviceKeys::generate)
                    .await
                    .map_err(|e| ClientError::Other(e.to_string()))?;
                self.store.put(ITEM_DEVICE_KEYS, &k.to_pkcs8_bundle())?;
                Ok(k)
            }
        }
    }

    /// ADR 0005 enrollment: the TLS key and CSR are generated on the device, the challenge
    /// signature binds the CSR fingerprint, and the edge returns `enrollmentId`/`pollSecret`.
    /// The poll secret is stored only in the KeyStore. Continue with [`Guide::poll_enrollment`].
    pub async fn enroll_csr(
        &mut self,
        code: &str,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> Result<EnrollResult> {
        let csr_path = Self::ensure_tls_csr(&self.profile, self.store.as_ref())?;
        let csr = std::fs::read_to_string(&csr_path)?;
        let csr_fp = tls::csr_fingerprint(&csr)?;
        let resp = self
            .enroll_bound(code, username, password, device_name, &csr_fp, Some(csr))
            .await?;
        let r: EnrollResult =
            serde_json::from_value(resp).map_err(|e| ClientError::Other(format!("kayıt yanıtı okunamadı: {e}")))?;
        match (&r.enrollment_id, &r.poll_secret) {
            (Some(id), Some(secret)) => {
                self.store.put(ITEM_ENROLLMENT_ID, id.as_bytes())?;
                self.store.put(ITEM_POLL_SECRET, secret.as_bytes())?;
            }
            _ => {
                return Err(ClientError::Other(
                    "kurum sunucusu CSR kaydı için yoklama bilgisi döndürmedi".into(),
                ));
            }
        }
        Ok(r)
    }

    /// Whether a CSR enrollment is waiting for approval in this profile.
    pub fn enrollment_pending(&self) -> Result<bool> {
        Ok(self.store.get(ITEM_POLL_SECRET)?.is_some())
    }

    /// One poll of `GET /devices/enrollment/{id}`. On APPROVED the leaf + issuing CA are written
    /// to the profile, the TLS client is rebuilt and the poll secret is deleted. On REJECTED the
    /// poll secret is deleted too.
    pub async fn poll_enrollment(&mut self) -> Result<EnrollmentState> {
        let id = self
            .store
            .get(ITEM_ENROLLMENT_ID)?
            .ok_or_else(|| ClientError::Profile("bekleyen kayıt yok; önce `guide enroll`".into()))?;
        let secret = self
            .store
            .get(ITEM_POLL_SECRET)?
            .ok_or_else(|| ClientError::Profile("yoklama sırrı yok; önce `guide enroll`".into()))?;
        let id = String::from_utf8(id.to_vec()).map_err(|e| ClientError::Other(e.to_string()))?;
        let secret = std::str::from_utf8(&secret).map_err(|e| ClientError::Other(e.to_string()))?;
        let st = self.api.enrollment_status(&id, secret).await?;
        match st.state {
            EnrollmentState::Pending => {}
            EnrollmentState::Approved => {
                let (Some(leaf), Some(chain)) = (&st.certificate_pem, &st.chain_pem) else {
                    return Err(ClientError::Other("onaylı kayıtta sertifika yok".into()));
                };
                self.install_certificate(ITEM_TLS_KEY, leaf, chain)?;
                self.store.delete(ITEM_POLL_SECRET)?;
                self.store.delete(ITEM_ENROLLMENT_ID)?;
                self.reload_tls().await?;
            }
            EnrollmentState::Rejected => {
                self.store.delete(ITEM_POLL_SECRET)?;
                self.store.delete(ITEM_ENROLLMENT_ID)?;
                // Back to "enroll": a new code starts a new enrollment (same device keys).
                self.config.device_id = None;
                self.config.device_fingerprint = None;
                self.profile.save_config(&self.config)?;
            }
        }
        Ok(st.state)
    }

    /// Poll until APPROVED/REJECTED or `timeout`. A refusal that passes (no network, 429, 503)
    /// does not end the wait: the administrator may need hours.
    pub async fn wait_enrollment(&mut self, interval: Duration, timeout: Duration) -> Result<EnrollmentState> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let last = tokio::time::Instant::now() + interval > deadline;
            match self.poll_enrollment().await {
                Ok(EnrollmentState::Pending) if !last => {}
                Err(e) if e.is_retryable() && !last => {}
                end => return end,
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Check that the leaf pairs with the key in `key_item` and was signed by the CA in `chain`,
    /// then write leaf + issuing CA (root excluded) to the profile.
    fn install_certificate(&self, key_item: &str, leaf: &str, chain: &str) -> Result<String> {
        let presented = tls::presented_chain(leaf, chain)?;
        let key = self
            .store
            .get(key_item)?
            .ok_or_else(|| ClientError::Tls("TLS anahtarı yok".into()))?;
        let ca = std::fs::read(&self.config.ca_path)?;
        tls::client_config(&ca, Some((presented.as_bytes(), &key)))?;
        tls::check_issuer(&presented, chain, &ca)?;
        crate::fsutil::write_atomic(&self.profile.cert_path(), presented.as_bytes())?;
        tls::cert_fingerprint(presented.as_bytes())
    }

    /// Renew the device certificate over the current mTLS session.
    ///
    /// Response loss (ADR 0008): the edge binds the new certificate and revokes the old one in
    /// the same transaction. The candidate key *and its CSR* are stored before the request, so a
    /// lost response is recovered by asking the edge, without a client certificate, for the
    /// certificate issued to that same CSR (`/devices/certificate/recover`, signed with the
    /// device key, 5 minute window). A pending candidate is always tried that way first; only
    /// when the edge has no renewal for it is a renewal sent, and always with the same CSR.
    /// [`Guide::open`] promotes the candidate if the process stopped between writing the
    /// certificate and swapping the key. Past the window, [`Guide::reenroll`] is the way back.
    pub async fn renew_certificate(&mut self) -> Result<String> {
        let (key, csr) = match (self.store.get(ITEM_TLS_KEY_NEXT)?, self.store.get(ITEM_TLS_CSR_NEXT)?) {
            (Some(key), Some(csr)) => {
                let csr = String::from_utf8(csr.to_vec()).map_err(|e| ClientError::Other(e.to_string()))?;
                if let Ok(fp) = self.recover_renewal_with(&key, &csr).await {
                    return Ok(fp);
                }
                (key, csr)
            }
            _ => {
                let (key, csr) = tls::generate_tls_key_and_csr(&format!("guide-device-{}", self.profile.name))?;
                self.store.put(ITEM_TLS_KEY_NEXT, &key)?;
                self.store.put(ITEM_TLS_CSR_NEXT, csr.as_bytes())?;
                (key, csr)
            }
        };
        match self.api.renew_certificate(&csr).await {
            Ok(st) => self.finish_renewal(&key, &csr, &st).await,
            Err(error) => match self.recover_renewal_with(&key, &csr).await {
                Ok(fp) => Ok(fp),
                Err(recover) => {
                    // The edge answered both: nothing was issued for this CSR, so there is no
                    // certificate a later attempt could still fetch.
                    if error.status().is_some() && recover.status() == Some(404) {
                        self.store.delete(ITEM_TLS_KEY_NEXT)?;
                        self.store.delete(ITEM_TLS_CSR_NEXT)?;
                    }
                    Err(error)
                }
            },
        }
    }

    /// The lifetime of the installed device certificate, up to the earliest end in its chain.
    /// `None` without a certificate.
    pub fn cert_life(&self) -> Option<tls::CertLife> {
        tls::cert_life(&std::fs::read(self.profile.cert_path()).ok()?).ok()
    }

    /// Whether a renewal was requested whose answer never arrived.
    fn renewal_pending(&self) -> Result<bool> {
        Ok(self.store.get(ITEM_TLS_KEY_NEXT)?.is_some() && self.store.get(ITEM_TLS_CSR_NEXT)?.is_some())
    }

    /// Renew the device certificate once two thirds of its life are over, at most one try a day; a
    /// renewal whose answer was lost is always finished first. `true`: a new certificate is
    /// installed. The edge has then ended the session, so the caller has to log in again.
    /// [`Guide::login`] does both; needs a logged-in session.
    pub async fn renew_if_due(&mut self) -> Result<bool> {
        if !self.renewal_pending()? {
            let now = time::OffsetDateTime::now_utc().unix_timestamp() + self.clock_offset;
            if !self.cert_life().is_some_and(|l| l.renewal_due(now) && !l.expired(now)) {
                return Ok(false);
            }
            let mark = self.profile.renewal_mark_path();
            let last = std::fs::read_to_string(&mark).ok().and_then(|s| s.trim().parse().ok());
            if last.is_some_and(|t: i64| (0..RENEWAL_RETRY_SECS).contains(&(now - t))) {
                return Ok(false);
            }
            crate::fsutil::write_atomic(&mark, now.to_string().as_bytes())?;
        }
        self.renew_certificate().await.map(|_| true)
    }

    /// Fetch the certificate the edge issued for the pending candidate (ADR 0008).
    pub async fn recover_renewal(&mut self) -> Result<String> {
        let key = self
            .store
            .get(ITEM_TLS_KEY_NEXT)?
            .ok_or_else(|| ClientError::Profile("bekleyen yenileme yok".into()))?;
        let csr = self
            .store
            .get(ITEM_TLS_CSR_NEXT)?
            .ok_or_else(|| ClientError::Profile("bekleyen yenileme yok".into()))?;
        let csr = String::from_utf8(csr.to_vec()).map_err(|e| ClientError::Other(e.to_string()))?;
        self.recover_renewal_with(&key, &csr).await
    }

    async fn recover_renewal_with(&mut self, key: &[u8], csr: &str) -> Result<String> {
        let device_id = self
            .config
            .device_id
            .ok_or_else(|| ClientError::Profile("cihaz kimliği yok".into()))?;
        let keys = self.keys()?;
        let request = guide_contracts::CertificateRecoverRequest {
            device_id,
            csr: csr.to_string(),
            signature: keys.sign(&guide_contracts::renewal_recover_bytes(
                device_id,
                &tls::csr_fingerprint(csr)?,
            )),
        };
        let ca = std::fs::read(&self.config.ca_path)?;
        let anonymous = Self::build_api(&self.config, &self.store, tls::client_config(&ca, None)?).await?;
        let st = anonymous.recover_certificate(&request).await?;
        self.finish_renewal(key, csr, &st).await
    }

    async fn finish_renewal(&mut self, key: &[u8], csr: &str, st: &EnrollmentStatus) -> Result<String> {
        let (Some(leaf), Some(chain)) = (&st.certificate_pem, &st.chain_pem) else {
            return Err(ClientError::Other("yenileme yanıtında sertifika yok".into()));
        };
        let old_cert = std::fs::read(self.profile.cert_path()).ok();
        let fp = self.install_certificate(ITEM_TLS_KEY_NEXT, leaf, chain)?;
        if let Err(e) = self.store.put(ITEM_TLS_KEY, key) {
            if let Some(c) = old_cert {
                crate::fsutil::write_atomic(&self.profile.cert_path(), &c)?;
            }
            return Err(e);
        }
        self.store.delete(ITEM_TLS_KEY_NEXT)?;
        self.store.delete(ITEM_TLS_CSR_NEXT)?;
        crate::fsutil::write_atomic(&self.profile.csr_path(), csr.as_bytes())?;
        self.reload_tls().await?;
        Ok(fp)
    }

    /// Enroll this profile again after the administrator revoked its device (lost or revoked
    /// certificate, renewal window missed). The old TLS key, certificate, CSR, session and
    /// pending renewal are discarded with its device keys, and new ones are generated: what was
    /// sealed to the revoked device is not served to the new one, and the local history has its
    /// own key (`local-store-key`), which stays. Continue with [`Guide::wait_enrollment`] as for a first
    /// enrollment; the administrator compares the new key fingerprint. After a refusal
    /// [`Guide::enroll_csr`] tries again with a new code.
    pub async fn reenroll(
        &mut self,
        code: &str,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> Result<EnrollResult> {
        self.same_user(username)?;
        for item in [
            ITEM_DEVICE_KEYS,
            ITEM_DEVICE_KEYS_PREVIOUS,
            ITEM_TLS_KEY,
            ITEM_TLS_KEY_NEXT,
            ITEM_TLS_CSR_NEXT,
            ITEM_REFRESH,
            ITEM_POLL_SECRET,
            ITEM_ENROLLMENT_ID,
        ] {
            self.store.delete(item)?;
        }
        for path in [self.profile.cert_path(), self.profile.csr_path()] {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        self.config.device_id = None;
        self.config.device_fingerprint = None;
        self.profile.save_config(&self.config)?;
        let ca = std::fs::read(&self.config.ca_path)?;
        self.tls = tls::client_config(&ca, None)?;
        self.api = Arc::new(Self::build_api(&self.config, &self.store, self.tls.clone()).await?);
        self.enroll_csr(code, username, password, device_name).await
    }

    /// Every enrollment asks this first, also the one after a failed [`Guide::reenroll`].
    fn same_user(&self, username: &str) -> Result<()> {
        match self.profile.other_user(username)? {
            None => Ok(()),
            name => Err(ClientError::OtherUser { name }),
        }
    }

    async fn enroll_bound(
        &mut self,
        code: &str,
        username: &str,
        password: &str,
        device_name: &str,
        bound_fp: &str,
        csr: Option<String>,
    ) -> Result<serde_json::Value> {
        self.same_user(username)?;
        let keys = self.ensure_device_keys().await?;
        let ch = self.api.challenge().await?;
        let sig = keys.sign(&guide_crypto::enroll_challenge_bytes(&ch.challenge, bound_fp)?);
        let req = EnrollRequest {
            code: code.into(),
            username: username.into(),
            password: password.into(),
            device_name: device_name.into(),
            sign_public_key: keys.sign_public_b64(),
            wrap_public_key: keys.wrap_public_b64(),
            challenge_id: ch.challenge_id,
            challenge_signature: sig,
            csr,
        };
        let resp = self.api.enroll(&req).await?;
        if let Some(d) = resp
            .get("deviceId")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok())
        {
            self.config.device_id = Some(d);
        }
        if let Some(v) = resp.get("keyVersion").and_then(|v| v.as_u64()) {
            self.config.key_version = v as u32;
        }
        self.config.username = Some(username.into());
        self.config.device_fingerprint = Some(keys.fingerprint());
        self.profile.save_config(&self.config)?;
        Ok(resp)
    }

    /// Log in with the password. Also renews the device certificate when it is due
    /// ([`Guide::renew_if_due`]), so an active device never runs into its end.
    pub async fn login(&mut self, username: &str, password: &str) -> Result<MeView> {
        // The answer to an earlier renewal was lost: the edge may already refuse the old certificate.
        if self.renewal_pending()? {
            let _ = self.recover_renewal().await;
        }
        self.api.login(username, password).await?;
        // Renewal needs a session and ends it, and only here is the password at hand to log in
        // again. It never stands in the way of the login itself.
        if matches!(self.renew_if_due().await, Ok(true)) {
            self.api.login(username, password).await?;
        }
        let before = self.config.username.replace(username.into());
        let me = self.whoami().await;
        if let Err(ClientError::OtherUser { .. }) = me {
            self.config.username = before;
        }
        me
    }

    pub async fn logout(&self) -> Result<()> {
        self.api.logout().await
    }

    /// `GET /me`; also records user/device ids in config.json. A session of someone else than the
    /// user whose messages are here is ended.
    pub async fn whoami(&mut self) -> Result<MeView> {
        let me = self.api.me().await?;
        let other = self.config.user_id.is_some_and(|u| u != me.user_id);
        if other && self.profile.local_store_path().exists() {
            let _ = self.api.logout().await;
            let name = self.profile.load_config()?.username;
            return Err(ClientError::OtherUser { name });
        }
        let changed = self.config.user_id != Some(me.user_id)
            || (me.device_id.is_some() && self.config.device_id != me.device_id);
        self.config.user_id = Some(me.user_id);
        if me.device_id.is_some() {
            self.config.device_id = me.device_id;
        }
        if changed {
            self.profile.save_config(&self.config)?;
        }
        Ok(me)
    }

    pub async fn directory(&self, q: Option<&str>) -> Result<Vec<DirectoryEntry>> {
        let mut all = self.api.directory().await?;
        if let Some(q) = q.map(|q| q.trim().to_lowercase()).filter(|q| !q.is_empty()) {
            all.retain(|e| e.display_name.to_lowercase().contains(&q) || e.device_name.to_lowercase().contains(&q));
        }
        Ok(all)
    }

    /// Resolve `--to`: device id, or a unique display/device name match.
    pub async fn resolve_recipient(&self, to: &str) -> Result<DirectoryEntry> {
        let all = self.api.directory().await?;
        if let Ok(id) = to.parse::<Uuid>() {
            return all
                .into_iter()
                .find(|e| e.device_id == id)
                .ok_or_else(|| ClientError::NotFound("alıcı cihaz dizinde yok".into()));
        }
        let m: Vec<_> = all
            .into_iter()
            .filter(|e| {
                e.display_name.eq_ignore_ascii_case(to)
                    || e.device_name.eq_ignore_ascii_case(to)
                    || e.user_id.to_string() == to
            })
            .collect();
        match m.len() {
            1 => Ok(m.into_iter().next().unwrap()),
            0 => Err(ClientError::NotFound(format!("'{to}' dizinde bulunamadı"))),
            _ => Err(ClientError::Other(format!(
                "'{to}' birden çok cihazla eşleşti; cihaz kimliği verin"
            ))),
        }
    }

    pub fn trust_status(&self, e: &DirectoryEntry) -> Result<TrustStatus> {
        Ok(TrustStore::load(&self.profile.trust_path())?.status(e))
    }

    // ------------------------------------------------------------ send

    /// Full send: trust check, size check, create, seal to spool, envelope, route/upload, commit.
    pub async fn send_file(&self, to: &DirectoryEntry, trust: TrustDecision, path: &Path) -> Result<TransferView> {
        let h = self.begin_send(to, trust, path, None).await?;
        self.finish_send(h).await
    }

    /// Phase 1 of a send (returns quickly with the transfer id): trust and size checks,
    /// `POST /transfers`, local-only metadata (file name, recipient name; never sent to the
    /// edge). Emits `Progress::SendStarted`. Several sends may run concurrently.
    pub async fn begin_send(
        &self,
        to: &DirectoryEntry,
        trust: TrustDecision,
        path: &Path,
        conversation: Option<Uuid>,
    ) -> Result<SendHandle> {
        TrustStore::confirm_in(&self.profile.trust_path(), &[to], trust)?;
        let size = spool::check_source(path)?;
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| ClientError::Other("dosya adı UTF-8 değil".into()))?;
        let file_name = guide_crypto::safe_file_name(file_name)?;
        crate::fsutil::ensure_space(&self.profile.tmp_dir(), spool::spool_bytes(size))?;
        self.keys()?;
        let req = CreateTransferRequest {
            recipient_device_id: to.device_id,
            size_bytes: size,
            recipient_key_version: to.key_version,
        };
        let v = self
            .api
            .create_transfer(&req, &crate::api::new_idempotency_key())
            .await?;
        if v.size_bytes != size
            || v.chunk_count != chunk_count(size)
            || v.recipient_device_id != to.device_id
            || v.recipient_user_id != to.user_id
            || v.recipient_key_version != to.key_version
            || self.config.user_id.is_some_and(|me| v.sender_user_id != me)
        {
            return Err(ClientError::State("sunucu yanıtı istekle uyuşmuyor".into()));
        }
        if let Err(e) = self.start_spool(v.transfer_id) {
            let _ = self.api.cancel(v.transfer_id, v.version).await;
            return Err(e);
        }
        let _ = self.record_transfer(TransferMeta {
            peer_name: Some(format!("{} ({})", to.display_name, to.device_name)),
            peer_device_id: Some(to.device_id),
            conversation_id: conversation,
            size_bytes: Some(size),
            recipient_sign_key: Some(to.sign_public_key.clone()),
            ..TransferMeta::new(v.transfer_id, LocalDirection::Out, file_name.clone(), now_rfc3339())
        });
        self.emit(Progress::SendStarted {
            transfer_id: v.transfer_id,
            file_name: file_name.clone(),
            recipient: to.display_name.clone(),
        });
        self.emit(Progress::State {
            transfer_id: v.transfer_id,
            state: v.state,
            route: v.route,
        });
        Ok(SendHandle {
            transfer: v,
            file_name,
            path: path.to_owned(),
            to: to.clone(),
        })
    }

    /// Create the spool of a new transfer with its live-process marker: a spool without an envelope
    /// whose process is gone is an abandoned send (`close_unprepared`).
    fn start_spool(&self, id: Uuid) -> Result<()> {
        let new = self.profile.tmp_dir().join(format!("new-{id}"));
        crate::fsutil::private_dir(&new)?;
        crate::fsutil::write_atomic(&new.join("sealing.pid"), std::process::id().to_string().as_bytes())?;
        Ok(std::fs::rename(&new, self.profile.send_spool(id))?)
    }

    /// Close a transfer this device will not finish. What cannot be cancelled now is left as an
    /// empty spool, which `close_unprepared` cancels once the edge can be reached.
    async fn abandon(&self, id: Uuid, online: bool) {
        let closed = online
            && match self.cancel(id).await {
                Ok(_) => true,
                Err(_) => self.api.get_transfer(id).await.is_ok_and(|v| v.state.is_terminal()),
            };
        let dir = self.profile.send_spool(id);
        spool::remove_spool(&dir);
        if !closed {
            let _ = crate::fsutil::private_dir(&dir);
        }
    }

    /// The edge knows whether it has the message; the local store may have missed it. Only a definite
    /// answer counts, as the transfers of a message that arrived must not be cancelled.
    async fn share_fate(&self, share: &ShareOnDisk) -> ShareFate {
        /// The most rows `GET /conversations/{id}/receipts` gives, newest first.
        const RECEIPTS_LIMIT: usize = 200;
        let Ok(state) = self.local_state() else {
            return ShareFate::Unknown;
        };
        let told = |state: &LocalState| {
            let names = |m: &&StoredMessage| share.ids.iter().any(|id| m.transfer_ids.contains(id));
            state.messages.values().find(names).cloned()
        };
        if let Some(m) = told(&state) {
            return ShareFate::Sent(Some(Box::new(m)));
        }
        let conv = match (share.conversation, &share.message) {
            (Some(_), None) => return ShareFate::Unsent,
            (Some(conv), _) => Some(conv),
            (None, _) => share.ids.iter().find_map(|id| state.transfers.get(id)?.conversation_id),
        };
        let Some(conv) = conv else { return ShareFate::Unknown };
        let Ok(receipts) = self.api.receipts(conv).await else {
            return ShareFate::Unknown;
        };
        if receipts.conversation_id != conv {
            return ShareFate::Unknown;
        }
        let rows = receipts.receipts;
        let whole = rows.len() < RECEIPTS_LIMIT;
        let listed = |id: Uuid| rows.iter().any(|r| r.message_id == id);
        let Some(sealed) = &share.message else {
            // Which message it was is not known. One that this device cannot name may be the one.
            let whole = whole && self.sync_conversation(conv).await.is_ok();
            let Ok(state) = self.local_state() else {
                return ShareFate::Unknown;
            };
            return match told(&state) {
                Some(m) => ShareFate::Sent(Some(Box::new(m))),
                None if whole && rows.iter().all(|r| state.messages.contains_key(&r.message_id)) => ShareFate::Unsent,
                None => ShareFate::Unknown,
            };
        };
        if !listed(sealed.body.header.message_id) {
            // A full list is only an answer when it goes back to before this message.
            return match whole || share.before.is_some_and(listed) {
                true => ShareFate::Unsent,
                false => ShareFate::Unknown,
            };
        }
        // The edge's copy carries the time it arrived; it is gone once everyone has it.
        let _ = self.sync_conversation(conv).await;
        let stored = self.local_state().ok().and_then(|s| told(&s));
        ShareFate::Sent(stored.or_else(|| self.restore_sent(sealed)).map(Box::new))
    }

    /// Store a message of this device from its sealed copy.
    fn restore_sent(&self, sealed: &SealedMessage) -> Option<StoredMessage> {
        let (keys, me) = (self.keys().ok()?, self.my_device().ok()?);
        let plain = guide_crypto::message::open_message(sealed, &keys.sign_public_b64(), &keys, me).ok()?;
        let h = &sealed.body.header;
        let m = sent_message(
            h,
            plain,
            &keys,
            h.sent_at.clone(),
            (0, sealed.body.recipients.len() as u64),
        );
        self.keep_sent(&m);
        Some(m)
    }

    /// Settle file shares that were cut short: without a message their transfers are cancelled.
    async fn close_cut_shares(&self) -> Vec<(Uuid, Result<String>)> {
        let mut out = vec![];
        let files = std::fs::read_dir(self.profile.tmp_dir())
            .into_iter()
            .flatten()
            .flatten();
        for path in files.map(|f| f.path()) {
            let is_marker = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("share-") && n.ends_with(".json"));
            let Some(share) = is_marker.then(|| ShareMarker::cut_short(&path)).flatten() else {
                continue;
            };
            match self.share_fate(&share).await {
                ShareFate::Sent(_) => {}
                ShareFate::Unsent => {
                    for id in share.ids {
                        self.abandon(id, true).await;
                        out.push((id, Ok("yarım kalan paylaşım iptal edildi; yeniden paylaşın".into())));
                    }
                }
                // Asked again next time, as long as there is something to cancel.
                ShareFate::Unknown if self.any_open(&share.ids).await => continue,
                ShareFate::Unknown => {}
            }
            let _ = std::fs::remove_file(&path);
        }
        out
    }

    async fn any_open(&self, transfers: &[Uuid]) -> bool {
        for id in transfers {
            match self.api.get_transfer(*id).await {
                Ok(v) if v.state.is_terminal() => {}
                Err(e) if e.is_permanent_transfer_error() => {}
                _ => return true,
            }
        }
        false
    }

    /// Cancel sends that were created on the edge but never sealed (crash, or given up offline);
    /// they are never encrypted again under the same transfer.
    async fn close_unprepared(&self) -> Vec<(Uuid, Result<String>)> {
        let mut out = vec![];
        for (id, dir) in self.send_spools() {
            if sealing_alive(&dir) || spool::envelope_path(&dir).exists() {
                continue;
            }
            let r = match self.api.get_transfer(id).await {
                Ok(v) if !v.state.is_terminal() => self
                    .api
                    .cancel(id, v.version)
                    .await
                    .map(|_| "eksik hazırlık iptal edildi; yeniden gönderin".into()),
                Ok(v) => Ok(format!("gönderim {}", v.state.as_str())),
                Err(e) => Err(e),
            };
            if r.as_ref()
                .map_or_else(ClientError::is_permanent_transfer_error, |_| true)
            {
                spool::remove_spool(&dir);
            }
            out.push((id, r));
        }
        out
    }

    fn send_spools(&self) -> Vec<(Uuid, PathBuf)> {
        std::fs::read_dir(self.profile.tmp_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|d| {
                let id = d.file_name().to_str()?.strip_prefix("send-")?.parse().ok()?;
                Some((id, d.path()))
            })
            .collect()
    }

    /// Phase 2: seal to the spool, pin the envelope, route/upload, commit.
    pub async fn finish_send(&self, h: SendHandle) -> Result<TransferView> {
        let SendHandle {
            transfer: v,
            file_name,
            path,
            to,
        } = h;
        let size = v.size_bytes;
        let keys = self.keys()?;
        let header = Header {
            protocol: PROTOCOL_VERSION,
            transfer_id: v.transfer_id,
            sender_user_id: v.sender_user_id,
            sender_device_id: v.sender_device_id,
            sender_key_version: v.sender_key_version,
            recipient_user_id: v.recipient_user_id,
            recipient_device_id: v.recipient_device_id,
            recipient_key_version: v.recipient_key_version,
            size_bytes: size,
            chunk_count: v.chunk_count,
            expires_at: v.expires_at.clone(),
            nonce_prefix: guide_crypto::random_nonce_prefix(),
        };
        let dir = self.profile.send_spool(v.transfer_id);
        let (src, wrap, id) = (path, to.wrap_public_key.clone(), v.transfer_id);
        let prog = self.progress.clone();
        let dir2 = dir.clone();
        let sealed = tokio::task::spawn_blocking(move || {
            spool::seal_to_spool(&src, &file_name, header, &wrap, &keys, &dir2, |d, t| {
                prog(&Progress::Sealing {
                    transfer_id: id,
                    done: d,
                    total: t,
                })
            })
        })
        .await
        .map_err(|e| ClientError::Other(e.to_string()))?;
        let env = match sealed {
            Ok(env) => env,
            Err(e) => {
                spool::remove_spool(&dir);
                let _ = self.api.cancel(id, v.version).await;
                return Err(e);
            }
        };
        // Kept for the receipt: the spool is gone by the time it arrives.
        let _ = self.update_transfer(id, |m| m.envelope_hash = Some(env.envelope_hash));
        let _ = std::fs::remove_file(dir.join("sealing.pid"));
        self.drive_upload(id).await
    }

    /// Drive a prepared transfer to QUEUED (or terminal) using the local spool. Safe to call
    /// again after a crash (`guide resume`): uploads only chunks the edge lacks. While another call
    /// drives the same transfer, this one waits and then reports how it ended.
    pub async fn drive_upload(&self, id: Uuid) -> Result<TransferView> {
        let dir = self.profile.send_spool(id);
        let driver = driver_of(&dir);
        let waited = driver.try_lock().is_err();
        let _g = driver.lock().await;
        if waited && !spool::envelope_path(&dir).exists() {
            return self.api.get_transfer(id).await;
        }
        self.drive(id, &dir).await
    }

    /// Continue an unfinished transfer in either direction (a retry button).
    pub async fn resume_transfer(&self, id: Uuid) -> Result<TransferView> {
        if spool::envelope_path(&self.profile.send_spool(id)).exists() {
            return self.drive_upload(id).await;
        }
        if let Some(r) = self.resume_receive(id).await {
            r?;
        }
        self.api.get_transfer(id).await
    }

    /// Next to `watch`, ended with it: finish the uploads a lost connection interrupted. Not a job
    /// of the event pump, which runs one at a time and must not wait for a long upload.
    async fn resume_uploads(&self, online: &tokio::sync::Notify) -> std::convert::Infallible {
        let mut again = false;
        loop {
            if again {
                let _ = tokio::time::timeout(UPLOAD_RETRY, online.notified()).await;
            } else {
                online.notified().await;
            }
            again = false;
            // Copies of a share whose message was never sent are cancelled, not uploaded.
            let _ = self.close_cut_shares().await;
            for (id, dir) in self.send_spools() {
                let driver = driver_of(&dir);
                // Being sealed or uploaded by the send itself, which may still fail: look again.
                let Ok(_g) = driver.try_lock() else {
                    again = true;
                    continue;
                };
                if sealing_alive(&dir) {
                    again = true;
                    continue;
                }
                if !spool::envelope_path(&dir).exists() {
                    continue;
                }
                again |= self.drive(id, &dir).await.is_err_and(|e| e.is_retryable());
            }
        }
    }

    /// The caller holds the driver lock of the transfer.
    async fn drive(&self, id: Uuid, dir: &Path) -> Result<TransferView> {
        let env = spool::read_envelope(dir)?;
        let mut preparing_polls = 0;
        let mut direct_tried = false;
        let (mut direct_done, mut direct_wait) = (false, 0u32);
        for _ in 0..200 {
            let v = self.api.get_transfer(id).await?;
            self.emit(Progress::State {
                transfer_id: id,
                state: v.state,
                route: v.route,
            });
            match v.state {
                TransferState::Preparing => {
                    if preparing_polls == 0 {
                        // (Re-)pin the envelope from the spool; identical bytes, so a replay is harmless.
                        match self.api.put_envelope(id, &env).await {
                            Ok(_) => {}
                            Err(e) if e.status() == Some(409) => {}
                            Err(e) => return Err(e),
                        }
                        preparing_polls = 1;
                        continue;
                    }
                    preparing_polls += 1;
                    if preparing_polls > 30 {
                        return Err(ClientError::State(
                            "kurum sunucusu aktarımı hazırlıkta bekletiyor".into(),
                        ));
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                TransferState::Negotiating | TransferState::Direct => {
                    if direct_done {
                        // All chunks acknowledged directly: wait for the recipient's receipt,
                        // never fall back (no second copy through the edge).
                        if direct_wait > 60 {
                            return Err(ClientError::State(
                                "doğrudan aktarım tamamlandı, teslim onayı bekleniyor".into(),
                            ));
                        }
                        direct_wait += 1;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                    let outcome = if direct_tried {
                        None
                    } else if self.p2p.is_some() && v.state == TransferState::Negotiating {
                        direct_tried = true;
                        Some(self.attempt_direct(&v, &env, dir).await)
                    } else {
                        None
                    };
                    let reason = match outcome {
                        Some(Ok(DirectOutcome::Completed)) => {
                            direct_done = true;
                            continue;
                        }
                        Some(Ok(DirectOutcome::Fallback(r))) => r,
                        Some(Err(_)) => RouteReason::ConnectFailed,
                        None if v.state == TransferState::Direct => RouteReason::ProgressTimeout,
                        None => RouteReason::ConnectFailed,
                    };
                    self.emit(Progress::RouteFallback {
                        transfer_id: id,
                        reason,
                    });
                    // The attempt may have moved the version (DIRECT_READY): re-read first.
                    let v = self.api.get_transfer(id).await?;
                    if !matches!(v.state, TransferState::Negotiating | TransferState::Direct) {
                        continue;
                    }
                    match self
                        .api
                        .route(
                            id,
                            &RouteRequest {
                                expected_version: v.version,
                                reason,
                            },
                        )
                        .await
                    {
                        Ok(_) => {}
                        Err(e) if e.status() == Some(409) => {}
                        Err(e) => return Err(e),
                    }
                }
                TransferState::Uploading => {
                    let have: std::collections::HashSet<u64> = v.stored_chunks.iter().copied().collect();
                    let n = v.chunk_count;
                    let base = have.len() as u64;
                    for (k, i) in (1..=n).filter(|i| !have.contains(i)).enumerate() {
                        let b = spool::read_chunk(dir, &env, i)?;
                        self.api.put_chunk(id, i, b).await?;
                        let done = base + k as u64 + 1;
                        self.emit(Progress::Uploading {
                            transfer_id: id,
                            done,
                            total: n,
                        });
                    }
                    let v2 = self.api.get_transfer(id).await?;
                    if v2.state == TransferState::Uploading && v2.stored_chunks.len() as u64 >= n {
                        match self.api.commit(id, v2.version).await {
                            Ok(_) => {}
                            Err(e) if e.status() == Some(409) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                TransferState::Queued | TransferState::Downloading | TransferState::Delivered => {
                    spool::remove_spool(dir);
                    return Ok(v);
                }
                s => {
                    spool::remove_spool(dir);
                    return Err(ClientError::State(format!(
                        "aktarım {} ({})",
                        s.as_str(),
                        v.reason.unwrap_or_default()
                    )));
                }
            }
        }
        Err(ClientError::State("aktarım ilerlemiyor".into()))
    }

    pub async fn cancel(&self, id: Uuid) -> Result<TransferView> {
        let v = self.api.get_transfer(id).await?;
        self.api.cancel(id, v.version).await?;
        spool::remove_spool(&self.profile.send_spool(id));
        self.api.get_transfer(id).await
    }

    // ------------------------------------------------------------ receive

    /// The newest transfers, and behind them every older one that is still open.
    async fn transfers(&self, dir: Direction) -> Result<Vec<TransferView>> {
        let newest = self
            .api
            .list_transfers_page(Some(dir), None, None, MAX_PAGE_LIMIT)
            .await?;
        let mut all = newest.items;
        if newest.next_cursor.is_none() {
            return Ok(all);
        }
        for state in OPEN_STATES {
            let mut cursor: Option<String> = None;
            loop {
                let page = self
                    .api
                    .list_transfers_page(Some(dir), Some(state), cursor.as_deref(), MAX_PAGE_LIMIT)
                    .await?;
                for t in page.items {
                    if !all.iter().any(|a| a.transfer_id == t.transfer_id) {
                        all.push(t);
                    }
                }
                if page.next_cursor.is_none() || page.next_cursor == cursor {
                    break;
                }
                cursor = page.next_cursor;
            }
        }
        Ok(all)
    }

    pub async fn inbox(&self) -> Result<Vec<TransferView>> {
        let me = self.config.device_id;
        let mut all = self.transfers(Direction::Incoming).await?;
        all.retain(|t| me.is_none_or(|d| t.recipient_device_id == d));
        Ok(all)
    }

    /// [`Guide::inbox`] with the standing of each sending device, for a warning before the user
    /// accepts.
    pub async fn incoming(&self) -> Result<Vec<IncomingTransfer>> {
        let store = TrustStore::load(&self.profile.trust_path())?;
        let trust = |v: &TransferView| match store.devices.get(&v.sender_device_id) {
            None => SenderTrust::New,
            Some(t) if t.user_id == v.sender_user_id && t.key_version == v.sender_key_version => SenderTrust::Known,
            Some(_) => SenderTrust::Changed,
        };
        let all = self.inbox().await?.into_iter();
        Ok(all
            .map(|view| IncomingTransfer {
                sender_trust: trust(&view),
                view,
            })
            .collect())
    }

    /// The sender of a waiting transfer, compared key by key before anything is downloaded. `None`:
    /// confirmed. Otherwise what the user has to decide; the answer goes to
    /// [`Guide::receive_approved`] as `(entry.device_id, entry.fingerprint)`.
    pub async fn incoming_trust(&self, id: Uuid) -> Result<Option<PendingTrust>> {
        let v = self.api.get_transfer(id).await?;
        Self::check_open(&v, self.my_device()?)?;
        let mut entry = self
            .sender_entry(v.sender_device_id, v.sender_user_id, v.sender_key_version)
            .await?;
        let store = TrustStore::load(&self.profile.trust_path())?;
        let status = store.compare(entry.device_id, entry.user_id, &entry.fingerprint);
        if status == TrustStatus::Known {
            return Ok(None);
        }
        self.name_sender(&mut entry).await;
        Ok(Some(store.pending(entry, status)))
    }

    pub async fn outbox(&self) -> Result<Vec<TransferView>> {
        self.transfers(Direction::Outgoing).await
    }

    pub async fn status(&self, id: Uuid) -> Result<TransferView> {
        self.api.get_transfer(id).await
    }

    pub fn journal(&self) -> Result<Journal> {
        Journal::load(&self.profile.journal_path())
    }

    /// The received files, unfinished ones included: the journal entries with the name, path and
    /// hash of delivered files filled in from the encrypted store, which is where they are kept.
    pub fn received(&self) -> Result<Vec<JournalEntry>> {
        let mut all: Vec<JournalEntry> = self.journal()?.entries.into_values().collect();
        if all.iter().any(|e| e.file_name.is_none())
            && let Ok(st) = self.local_state()
        {
            for e in &mut all {
                recall(e, st.transfers.get(&e.transfer_id));
            }
        }
        Ok(all)
    }

    /// Move the details of a delivered file from the plain journal to the encrypted store.
    /// The journal keeps them when the store cannot take them.
    fn retire(&self, e: &mut JournalEntry) {
        let Some(name) = e.file_name.clone() else { return };
        let stored = self.update_transfer_or(
            e.transfer_id,
            || TransferMeta::new(e.transfer_id, LocalDirection::In, name, e.updated_at.clone()),
            |m| {
                m.saved_path = e.final_path.clone();
                m.file_hash = e.file_hash.clone();
                m.size_bytes = Some(e.size_bytes);
            },
        );
        if stored.is_ok() {
            (e.file_name, e.temp_path, e.final_path, e.file_hash) = (None, None, None, None);
            e.dest_dir = PathBuf::new();
        }
    }

    /// Journals written up to v0.1.1 name every file ever received. Left for the next time while a
    /// download holds the journal: the event pump must not wait for it.
    fn retire_delivered(&self) {
        let Ok(_g) = self.journal_lock.try_lock() else { return };
        let Ok(mut journal) = self.journal() else { return };
        let mut changed = false;
        for e in journal.entries.values_mut() {
            if e.stage == Stage::ReceiptSent && e.file_name.is_some() {
                self.retire(e);
                changed |= e.file_name.is_none();
            }
        }
        if changed {
            let _ = journal.save();
        }
    }

    pub async fn reject(&self, id: Uuid) -> Result<TransferView> {
        let v = self.api.get_transfer(id).await?;
        self.api.reject(id, v.version).await?;
        self.api.get_transfer(id).await
    }

    fn check_open(v: &TransferView, me: Uuid) -> Result<()> {
        if v.recipient_device_id != me {
            return Err(ClientError::State("aktarım bu cihaza ait değil".into()));
        }
        if v.state.is_terminal() {
            return Err(ClientError::State(format!("aktarım {}", v.state.as_str())));
        }
        // Expiry is the edge's decision (its answer is EXPIRED or 410): this device's clock may be
        // off by more than the lifetime of the transfer.
        Ok(())
    }

    /// Accept (download lease), verify, publish without overwrite, sign and send receipt.
    /// Stops with [`ClientError::SenderKeyChanged`] before anything is downloaded when the sender's
    /// key is not the confirmed one.
    pub async fn receive(&self, id: Uuid, dest_dir: &Path) -> Result<ReceiveOutcome> {
        self.receive_approved(id, dest_dir, &[]).await
    }

    /// [`Guide::receive`] with sender fingerprints the user has just confirmed.
    pub async fn receive_approved(&self, id: Uuid, dest_dir: &Path, approvals: &Approvals) -> Result<ReceiveOutcome> {
        self.receive_via(id, dest_dir, None, approvals).await
    }

    /// `link`: chunks come over an open direct channel (post DIRECT_READY, direct permit)
    /// instead of the edge (download permit). Same sidecar, so a TCP fallback resumes.
    async fn receive_via(
        &self,
        id: Uuid,
        dest_dir: &Path,
        link: Option<&mut crate::p2p::Link>,
        approvals: &Approvals,
    ) -> Result<ReceiveOutcome> {
        let _g = self.journal_lock.lock().await;
        let mut journal = self.journal()?;
        if let Some(e) = journal.get(id).filter(|e| e.stage != Stage::Downloading).cloned()
            && let Some(done) = self.resume_saved(&mut journal, e, approvals).await?
        {
            return Ok(done);
        }
        self.download(&mut journal, id, dest_dir, link, approvals).await
    }

    /// The key a sending device published under `version`, as a directory entry without names.
    async fn sender_entry(&self, device: Uuid, user: Uuid, version: u32) -> Result<DirectoryEntry> {
        let keys = self.api.device_keys(device, version).await?;
        let fingerprint = guide_crypto::key_fingerprint(&keys.sign_public_key, &keys.wrap_public_key)?;
        if keys.fingerprint.as_deref().is_some_and(|f| f != fingerprint) {
            return Err(ClientError::Crypto(guide_crypto::CryptoError::Key));
        }
        Ok(DirectoryEntry {
            user_id: user,
            display_name: String::new(),
            device_id: device,
            device_name: String::new(),
            key_version: version,
            sign_public_key: keys.sign_public_key,
            wrap_public_key: keys.wrap_public_key,
            fingerprint,
        })
    }

    /// Fill in the names for the screen. `false`: not listed, the names are placeholders.
    async fn name_sender(&self, e: &mut DirectoryEntry) -> bool {
        let listed = self.api.directory().await.unwrap_or_default();
        let listed = listed
            .into_iter()
            .find(|l| l.device_id == e.device_id && l.user_id == e.user_id);
        let found = listed.is_some();
        (e.display_name, e.device_name) = listed.map_or_else(
            || ("Gönderen".into(), "dizinde olmayan cihaz".into()),
            |l| (l.display_name, l.device_name),
        );
        found
    }

    /// The sender's signing key, compared with the trust store like the key of a message: a
    /// first-seen device passes marked `New`, a changed one needs the user's approval for exactly
    /// this fingerprint. `trust.json` is only written on an approval.
    async fn check_sender(&self, h: &Header, approvals: &Approvals) -> Result<(String, SenderTrust)> {
        let mut entry = self
            .sender_entry(h.sender_device_id, h.sender_user_id, h.sender_key_version)
            .await?;
        let path = self.profile.trust_path();
        let store = TrustStore::load(&path)?;
        let status = store.compare(entry.device_id, entry.user_id, &entry.fingerprint);
        let approved = approvals
            .iter()
            .any(|(d, f)| *d == entry.device_id && *f == entry.fingerprint);
        match status {
            TrustStatus::Known => {}
            _ if approved => {
                if !self.name_sender(&mut entry).await {
                    entry.display_name.clear();
                }
                // Read again: the user may have confirmed something while the name was fetched.
                let _writing = TrustStore::writing();
                let mut store = TrustStore::load(&path)?;
                // A file sealed under an older key must not take the place of a newer confirmed one.
                let held = store.devices.get(&entry.device_id);
                let older = held.is_some_and(|t| t.key_version > entry.key_version);
                if !older && store.compare(entry.device_id, entry.user_id, &entry.fingerprint) != TrustStatus::Known {
                    store.confirm(&entry);
                    store.save(&path)?;
                }
                return Ok((entry.sign_public_key, SenderTrust::Known));
            }
            TrustStatus::New => {}
            TrustStatus::Changed => {
                self.name_sender(&mut entry).await;
                return Err(ClientError::SenderKeyChanged(Box::new(store.pending(entry, status))));
            }
        }
        Ok((entry.sign_public_key, status.into()))
    }

    /// Forget a receive that can no longer complete: entry, unpublished plaintext, sealed prefix.
    /// A published file is never touched.
    fn forget_receive(&self, journal: &mut Journal, id: Uuid) -> Result<()> {
        if let Some(e) = journal.entries.remove(&id) {
            if e.stage == Stage::Verified {
                settle_copy(&e);
            }
            if let Some(tmp) = &e.temp_path {
                let _ = std::fs::remove_file(tmp);
            }
            let _ = std::fs::remove_file(e.dest_dir.join(format!(".guide-{id}.part")));
            journal.save()?;
        }
        let _ = std::fs::remove_dir_all(self.recv_sidecar(id));
        Ok(())
    }

    fn recv_sidecar(&self, id: Uuid) -> PathBuf {
        self.profile.tmp_dir().join(format!("recv-{id}"))
    }

    /// Download, verify and publish. The caller holds `journal_lock`.
    async fn download(
        &self,
        journal: &mut Journal,
        id: Uuid,
        dest_dir: &Path,
        link: Option<&mut crate::p2p::Link>,
        approvals: &Approvals,
    ) -> Result<ReceiveOutcome> {
        let me = self.my_device()?;
        let keys = self.keys()?;
        let found: Result<(Envelope, TransferView)> = async {
            let v = self.api.get_transfer(id).await?;
            Self::check_open(&v, me)?;
            Ok((self.api.get_envelope(id).await?, v))
        }
        .await;
        let (env, v) = match found {
            Err(e) if e.is_permanent_transfer_error() || matches!(e, ClientError::State(_)) => {
                self.forget_receive(journal, id)?;
                return Err(e);
            }
            r => r?,
        };
        // Only now: a closed transfer is cleaned up even when the folder is gone, and an open one
        // keeps its progress until the folder is back.
        let publish::Dest { dir: dest, copies } = publish::check_dest_dir(dest_dir)?;
        let h = &env.body.header;
        if h.protocol != PROTOCOL_VERSION {
            return Err(ClientError::UnsupportedVersion);
        }
        if h.transfer_id != id
            || h.size_bytes != v.size_bytes
            || h.chunk_count != v.chunk_count
            || h.sender_user_id != v.sender_user_id
            || h.sender_device_id != v.sender_device_id
            || h.sender_key_version != v.sender_key_version
            || h.recipient_user_id != v.recipient_user_id
            || h.recipient_key_version != v.recipient_key_version
            || h.expires_at != v.expires_at
        {
            let e = ClientError::Crypto(guide_crypto::CryptoError::Header("sunucu kaydıyla uyuşmuyor"));
            self.report_integrity(id, &e).await;
            return Err(e);
        }
        // The envelope is what the edge announced: it is this device that holds another key. That
        // says nothing about the file, so the transfer stays open.
        if h.recipient_key_version != self.config.key_version {
            return Err(ClientError::LocalKeyVersion {
                wanted: h.recipient_key_version,
                held: self.config.key_version,
            });
        }
        let (sender_key, trust) = match self.check_sender(h, approvals).await {
            // The user decides on the transfer itself, not on a half-finished receive.
            Err(e @ ClientError::SenderKeyChanged(_)) => {
                self.forget_receive(journal, id)?;
                return Err(e);
            }
            r => r?,
        };
        crate::fsutil::ensure_space(&dest, v.size_bytes * if copies { 2 } else { 1 })?;
        let sidecar = self.recv_sidecar(id);
        let have = std::fs::metadata(sidecar.join(recv::SIDECAR_SEALED))
            .map(|m| m.len())
            .unwrap_or(0);
        let cipher_total = guide_crypto::cipher_len(v.size_bytes) + v.chunk_count.saturating_sub(1) * TAG_LEN;
        crate::fsutil::private_dir(&self.profile.tmp_dir())?;
        crate::fsutil::ensure_space(&self.profile.tmp_dir(), cipher_total.saturating_sub(have))?;
        let mut entry = JournalEntry {
            transfer_id: id,
            dest_dir: dest.clone(),
            stage: Stage::Downloading,
            envelope_hash: env.envelope_hash.clone(),
            file_name: None,
            temp_path: None,
            final_path: None,
            temp_identity: None,
            size_bytes: v.size_bytes,
            file_hash: None,
            receipt: None,
            updated_at: String::new(),
        };
        let (kind, version) = match link {
            None => (LeaseKind::Download, v.version),
            Some(_) => {
                self.api
                    .route(
                        id,
                        &RouteRequest {
                            expected_version: v.version,
                            reason: RouteReason::DirectReady,
                        },
                    )
                    .await?;
                (LeaseKind::Direct, self.api.get_transfer(id).await?.version)
            }
        };
        let lease = self
            .api
            .lease(
                id,
                &LeaseRequest {
                    kind,
                    expected_version: version,
                    lease_id: None,
                },
            )
            .await?;
        journal.put(entry.clone())?;
        let mut held = self.hold_lease(id, kind, lease);
        let prog = self.progress.clone();
        let progress = |d, t| {
            prog(&Progress::Downloading {
                transfer_id: id,
                done: d,
                total: t,
            })
        };
        let opened = match link {
            None => {
                let mut again = 0;
                loop {
                    let mut src = EdgeChunks {
                        api: &self.api,
                        id,
                        lease: held.lease.clone(),
                        lost: held.lost.clone(),
                    };
                    let r = recv::open_verify_resumable(
                        &env,
                        &sender_key,
                        &keys,
                        me,
                        &mut src,
                        &dest,
                        Some(&sidecar),
                        progress,
                    )
                    .await;
                    // A short gap leaves the permit as it is. After a longer one, ask for a new
                    // permit. Either way go on behind the chunks that are already here.
                    let cut = |e: &ClientError| {
                        held.lost.load(Ordering::SeqCst)
                            || e.is_api_code("lease_lost")
                            || e.is_api_code("lease_required")
                            || matches!(e, ClientError::Network(_))
                    };
                    match r {
                        Err(e) if again < LEASE_RETRIES && !matches!(e, ClientError::Crypto(_)) && cut(&e) => {
                            again += 1;
                            if matches!(e, ClientError::Network(_)) && !held.lost.load(Ordering::SeqCst) {
                                continue;
                            }
                            // The edge gives no second permit while this one is being renewed.
                            held.stop().await;
                            match self.lease_again(id, me).await {
                                Ok(l) => held = self.hold_lease(id, kind, l),
                                // Closed in the meantime.
                                Err(e) if e.is_permanent_transfer_error() || matches!(e, ClientError::State(_)) => {
                                    self.forget_receive(journal, id)?;
                                    return Err(e);
                                }
                                Err(_) => break Err(e),
                            }
                        }
                        r => break r,
                    }
                }
            }
            Some(link) => {
                let stall = self
                    .p2p
                    .as_ref()
                    .map(|c| c.stall)
                    .unwrap_or(Duration::from_secs(guide_contracts::DIRECT_STALL_SECS));
                let mut src =
                    crate::p2p::DirectChunks::new(link, stall, id, v.size_bytes, v.chunk_count, held.lost.clone());
                let r = recv::open_verify_resumable(
                    &env,
                    &sender_key,
                    &keys,
                    me,
                    &mut src,
                    &dest,
                    Some(&sidecar),
                    progress,
                )
                .await;
                match &r {
                    // ACK of the last chunk = whole file verified; the sender then waits for the receipt.
                    Ok(_) => src.finish().await?,
                    Err(ClientError::Crypto(_)) => src.abort(crate::p2p::abort::VERIFY_FAILED).await,
                    Err(_) => src.abort(crate::p2p::abort::STOP).await,
                }
                r
            }
        };
        let (tmp, manifest) = match opened {
            Ok(o) => (o.temp, o.manifest),
            Err(e) => {
                drop(held);
                if matches!(e, ClientError::Crypto(_)) {
                    // Edge-supplied data failed verification: forget progress, tell the edge.
                    journal.entries.remove(&id);
                    journal.save()?;
                    self.report_integrity(id, &e).await;
                } else if e.is_permanent_transfer_error() {
                    // Edge closed the transfer for good (e.g. 422 stored_chunk_corrupt): drop the
                    // journal entry and the sealed prefix; the `.part` is already removed. No receipt.
                    self.forget_receive(journal, id)?;
                }
                // Otherwise (network, lease): keep the journal entry and the verified
                // sealed prefix so `resume` continues without re-downloading it.
                return Err(e);
            }
        };
        // From here on the file is known by the name it is saved under.
        let name = publish::saved_name(&manifest.file_name)?;
        let _ = self.record_transfer(TransferMeta {
            peer_device_id: Some(h.sender_device_id),
            size_bytes: Some(v.size_bytes),
            ..TransferMeta::new(id, LocalDirection::In, name.clone(), now_rfc3339())
        });
        entry.stage = Stage::Verified;
        entry.file_name = Some(name);
        entry.temp_path = Some(tmp.clone());
        entry.file_hash = Some(manifest.file_hash.clone());
        journal.put(entry.clone())?;
        let _ = std::fs::remove_dir_all(&sidecar);

        let out = self.publish_and_receipt(journal, entry, &keys, &env, trust).await;
        drop(held);
        out
    }

    async fn publish_and_receipt(
        &self,
        journal: &mut Journal,
        mut entry: JournalEntry,
        keys: &DeviceKeys,
        env: &Envelope,
        trust: SenderTrust,
    ) -> Result<ReceiveOutcome> {
        let id = entry.transfer_id;
        let me = self.my_device()?;
        let tmp = entry
            .temp_path
            .clone()
            .ok_or_else(|| ClientError::State("geçici dosya yok".into()))?;
        let name = entry
            .file_name
            .clone()
            .ok_or_else(|| ClientError::State("dosya adı yok".into()))?;
        // A path at this stage: a copy that was being written when the last run ended.
        let copy = settle_copy(&entry);
        if copy.is_none() && entry.final_path.take().is_some() {
            entry.temp_identity = None;
        }
        let mut marked = true;
        let found = copy.or_else(|| {
            publish::find_published(
                &tmp,
                entry.temp_identity,
                Some(entry.size_bytes),
                &entry.dest_dir,
                &name,
            )
        });
        let final_path = match found {
            Some(p) => p,
            None => {
                // Re-check authorization/TTL right before publishing.
                let v = self.api.get_transfer(id).await?;
                if let Err(e) = Self::check_open(&v, me) {
                    self.forget_receive(journal, id)?;
                    return Err(e);
                }
                if entry.temp_identity.is_none() {
                    entry.temp_identity = publish::identity(&tmp);
                    journal.put(entry.clone())?;
                }
                let dir = entry.dest_dir.clone();
                let done = publish::publish(&tmp, &dir, &name, &mut |path, identity| {
                    entry.final_path = Some(path.to_owned());
                    entry.temp_identity = identity;
                    journal.put(entry.clone())
                })?;
                marked = done.marked;
                done.path
            }
        };
        entry.final_path = Some(final_path.clone());
        entry.stage = Stage::Published;
        entry.receipt = Some(recv::make_receipt(keys, env, me, now_rfc3339())?);
        journal.put(entry.clone())?;
        let _ = std::fs::remove_file(&tmp);
        self.emit(Progress::Published {
            transfer_id: id,
            path: final_path.clone(),
        });
        let mut out = self.send_receipt(journal, entry, Some(trust)).await?;
        out.warning = (!marked).then_some(publish::UNMARKED);
        Ok(out)
    }

    async fn send_receipt(
        &self,
        journal: &mut Journal,
        mut entry: JournalEntry,
        sender_trust: Option<SenderTrust>,
    ) -> Result<ReceiveOutcome> {
        let id = entry.transfer_id;
        let path = entry.final_path.clone().unwrap_or_default();
        let r = entry
            .receipt
            .clone()
            .ok_or_else(|| ClientError::State("makbuz yok".into()))?;
        match self.api.post_receipt(id, &r).await {
            Ok(_) => {
                entry.stage = Stage::ReceiptSent;
                self.retire(&mut entry);
                journal.put(entry.clone())?;
                self.emit(Progress::ReceiptSent { transfer_id: id });
                Ok(ReceiveOutcome {
                    transfer_id: id,
                    path,
                    receipt_sent: true,
                    status: entry.status_text(),
                    sender_trust,
                    warning: None,
                })
            }
            Err(e) => {
                if receipt_is_final(&e) {
                    // The file is saved, but retrying the receipt on every reconnect is pointless.
                    journal.entries.remove(&id);
                    journal.save()?;
                }
                self.emit(Progress::ReceiptPending {
                    transfer_id: id,
                    error: e.to_string(),
                });
                Ok(ReceiveOutcome {
                    transfer_id: id,
                    path,
                    receipt_sent: false,
                    status: entry.status_text(),
                    sender_trust,
                    warning: None,
                })
            }
        }
    }

    /// Continue an entry whose file was already verified; never create a second copy. `None`: no
    /// verified copy is left (the entry is dropped) and the file has to be downloaded again. The
    /// caller holds `journal_lock`.
    async fn resume_saved(
        &self,
        journal: &mut Journal,
        mut entry: JournalEntry,
        approvals: &Approvals,
    ) -> Result<Option<ReceiveOutcome>> {
        let id = entry.transfer_id;
        if entry.file_name.is_none() && entry.stage == Stage::ReceiptSent {
            recall(&mut entry, self.local_state()?.transfers.get(&id));
        }
        let hash = entry.file_hash.clone().unwrap_or_default();
        match entry.stage {
            Stage::Downloading => Ok(None),
            // The signed receipt states that the verified file was saved at that time. That stays
            // true when the user has since moved, edited or deleted it.
            Stage::Published => self.send_receipt(journal, entry, None).await.map(Some),
            Stage::ReceiptSent => {
                let path = entry
                    .final_path
                    .clone()
                    .ok_or_else(|| ClientError::State("yayın yolu yok".into()))?;
                recv::verify_file(&path, entry.size_bytes, &hash)?;
                Ok(Some(ReceiveOutcome {
                    transfer_id: id,
                    path,
                    receipt_sent: true,
                    status: entry.status_text(),
                    sender_trust: None,
                    warning: None,
                }))
            }
            Stage::Verified => {
                let tmp = entry.temp_path.clone().unwrap_or_default();
                // Where publishing renames (Android) the temp file may already be the final one.
                let copy = if tmp.exists() {
                    Some(tmp)
                } else {
                    entry.file_name.as_deref().and_then(|name| {
                        publish::find_published(
                            &tmp,
                            entry.temp_identity,
                            Some(entry.size_bytes),
                            &entry.dest_dir,
                            name,
                        )
                    })
                };
                if !copy.is_some_and(|p| recv::verify_file(&p, entry.size_bytes, &hash).is_ok()) {
                    self.forget_receive(journal, id)?;
                    return Ok(None);
                }
                let env = match self.api.get_envelope(id).await {
                    Err(e) if e.is_permanent_transfer_error() => {
                        self.forget_receive(journal, id)?;
                        return Err(e);
                    }
                    r => r?,
                };
                if env.envelope_hash != entry.envelope_hash {
                    return Err(ClientError::Crypto(guide_crypto::CryptoError::EnvelopeHash));
                }
                let trust = match self.check_sender(&env.body.header, approvals).await {
                    Err(e @ ClientError::SenderKeyChanged(_)) => {
                        self.forget_receive(journal, id)?;
                        return Err(e);
                    }
                    r => r?.1,
                };
                let keys = self.keys()?;
                self.publish_and_receipt(journal, entry, &keys, &env, trust)
                    .await
                    .map(Some)
            }
        }
    }

    /// Finish one journaled receive. The entry is read under the lock: `None` when a concurrent
    /// receive has finished or closed it in the meantime.
    async fn resume_receive(&self, id: Uuid) -> Option<Result<ReceiveOutcome>> {
        let _g = self.journal_lock.lock().await;
        let mut journal = match self.journal() {
            Ok(j) => j,
            Err(e) => return Some(Err(e)),
        };
        let entry = journal.get(id).filter(|e| e.stage != Stage::ReceiptSent).cloned()?;
        let dir = entry.dest_dir.clone();
        Some(match self.resume_saved(&mut journal, entry, &[]).await {
            Ok(Some(done)) => Ok(done),
            Ok(None) => self.download(&mut journal, id, &dir, None, &[]).await,
            Err(e) => Err(e),
        })
    }

    /// Resume all unfinished receive journal entries and sender spools.
    pub async fn resume(&self) -> Vec<(Uuid, Result<String>)> {
        let mut out = vec![];
        self.retire_delivered();
        if let Ok(j) = self.journal() {
            for e in j.pending() {
                let id = e.transfer_id;
                if let Some(r) = self.resume_receive(id).await {
                    out.push((id, r.map(|o| format!("{}: {}", o.status, o.path.display()))));
                }
            }
        }
        out.extend(self.close_cut_shares().await);
        out.extend(self.close_unprepared().await);
        for (id, dir) in self.send_spools() {
            if !sealing_alive(&dir) && spool::envelope_path(&dir).exists() {
                let r = self.drive_upload(id).await;
                out.push((id, r.map(|v| format!("gönderim {}", v.state.as_str()))));
            }
        }
        out
    }

    fn spawn_lease_renewal(
        &self,
        id: Uuid,
        kind: LeaseKind,
        lease: Arc<Mutex<LeaseView>>,
        lost: Arc<AtomicBool>,
    ) -> LeaseRenewal {
        let api = self.api.clone();
        LeaseRenewal(tokio::spawn(async move {
            let life = Duration::from_secs(LEASE_SECS);
            let mut ends = tokio::time::Instant::now() + life;
            loop {
                tokio::time::sleep(Duration::from_secs(LEASE_RENEW_SECS)).await;
                let cur = lease.lock().await.clone();
                let req = LeaseRequest {
                    kind,
                    expected_version: cur.version,
                    lease_id: Some(cur.lease_id),
                };
                // The permit is valid until its end, so a network error is no reason to stop yet.
                let renewed = loop {
                    let asked = tokio::time::Instant::now();
                    match tokio::time::timeout_at(ends, api.lease(id, &req)).await {
                        Ok(Ok(l)) => break Some((l, asked + life)),
                        Ok(Err(e)) if e.is_retryable() => tokio::time::sleep(Duration::from_secs(1)).await,
                        _ => break None,
                    }
                };
                let Some((l, end)) = renewed else {
                    lost.store(true, Ordering::SeqCst);
                    return;
                };
                *lease.lock().await = l;
                ends = end;
            }
        }))
    }

    fn hold_lease(&self, id: Uuid, kind: LeaseKind, lease: LeaseView) -> HeldLease {
        let lease = Arc::new(Mutex::new(lease));
        let lost = Arc::new(AtomicBool::new(false));
        HeldLease {
            renew: self.spawn_lease_renewal(id, kind, lease.clone(), lost.clone()),
            lease,
            lost,
        }
    }

    /// A new download permit in place of a lost one. The version is read again each time (the edge
    /// raises it when it takes the transfer back to the queue), and the old permit may still have
    /// some seconds to run.
    async fn lease_again(&self, id: Uuid, me: Uuid) -> Result<LeaseView> {
        for _ in 0..5 {
            let v = self.api.get_transfer(id).await?;
            Self::check_open(&v, me)?;
            let req = LeaseRequest {
                kind: LeaseKind::Download,
                expected_version: v.version,
                lease_id: None,
            };
            match self.api.lease(id, &req).await {
                Err(e) if e.status() == Some(409) => tokio::time::sleep(Duration::from_secs(LEASE_RENEW_SECS)).await,
                r => return r,
            }
        }
        Err(ClientError::Network("indirme izni yenilenemedi".into()))
    }

    // ------------------------------------------------------------ realtime

    /// Stay online: presence.ready, listen for hints, re-read state, optionally auto-receive.
    /// Returns only on session revocation or a non-retryable error.
    /// Uploads interrupted by a lost connection go on beside it.
    pub async fn watch(&self, auto_accept: Option<&Path>) -> Result<()> {
        let online = tokio::sync::Notify::new();
        tokio::select! {
            r = self.watch_events(auto_accept, &online) => r,
            never = self.resume_uploads(&online) => match never {},
        }
    }

    async fn watch_events(&self, auto_accept: Option<&Path>, online: &tokio::sync::Notify) -> Result<()> {
        let mut attempt = 0u32;
        loop {
            let mut restarting = false;
            let res: Result<()> = async {
                let token = self.api.access_token().await?;
                let mut conn = match ws::connect(&self.config.edge_url, self.tls.clone(), &token).await {
                    Err(e) if e.status() == Some(401) => {
                        let t = self.api.refresh_now(&token).await?;
                        ws::connect(&self.config.edge_url, self.tls.clone(), &t).await
                    }
                    r => r,
                }
                .map_err(|e| self.api.explain(e))?;
                ws::send_event(&mut conn, &ws::presence_ready()).await?;
                attempt = 0;
                let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<EventEnvelope>();
                let port = self.hub.attach(out_tx);
                // Events may have been missed: reconcile from the API first.
                let mut queue = self.backlog(auto_accept).await;
                online.notify_one();
                // Conversations whose delivery or read state changed, gathered for a moment.
                let mut receipts = std::collections::BTreeSet::new();
                let mut receipts_at = tokio::time::Instant::now();
                let (mut sink, mut stream) = futures_util::StreamExt::split(conn);
                let mut alive = ws::Liveness::new();
                // At most one receive runs next to the event pump: a direct one needs the pump for
                // signaling, and a long download must not hold up messages.
                let mut job: Option<Job<'_>> = None;
                let r: Result<()> = loop {
                    use futures_util::{SinkExt, StreamExt};
                    use tokio_tungstenite::tungstenite::Message;
                    if job.is_none()
                        && let Some(w) = queue.pop_front()
                    {
                        job = Some(Job {
                            direct: false,
                            run: Box::pin(self.run_work(w, auto_accept)),
                        });
                    }
                    tokio::select! {
                        Some(o) = out_rx.recv() => {
                            if let Err(e) = sink.send(Message::Text(serde_json::to_string(&o).expect("json").into())).await {
                                break Err(ClientError::Network(e.to_string()));
                            }
                        }
                        _ = async { job.as_mut().expect("guarded").run.as_mut().await }, if job.is_some() => job = None,
                        _ = tokio::time::sleep_until(receipts_at), if !receipts.is_empty() => {
                            for conv in std::mem::take(&mut receipts) {
                                let _ = alongside(&mut job, self.refresh_receipts(conv)).await;
                            }
                            alive.seen();
                        }
                        ok = alive.tick() => {
                            if !ok || sink.send(Message::Ping(Default::default())).await.is_err() {
                                break Err(ClientError::Network("sunucu bağlantısı yanıt vermiyor".into()));
                            }
                        }
                        m = stream.next() => {
                            alive.seen();
                            let ev = match m {
                                None | Some(Ok(Message::Close(_))) => break Ok(()),
                                Some(Err(e)) => break Err(ClientError::Network(e.to_string())),
                                Some(Ok(Message::Ping(p))) => { let _ = sink.send(Message::Pong(p)).await; continue }
                                Some(Ok(Message::Text(t))) => match serde_json::from_str::<EventEnvelope>(&t) {
                                    Ok(ev) if ev.v == PROTOCOL_VERSION => ev,
                                    _ => continue,
                                },
                                Some(Ok(_)) => continue,
                            };
                            if ev.kind.starts_with("rtc.") {
                                if !self.hub.deliver(&ev) && ev.kind == events::RTC_OFFER {
                                    match (auto_accept, job.is_none(), self.p2p.is_some()) {
                                        (Some(dir), true, true) => {
                                            job = Some(Job { direct: true, run: Box::pin(self.direct_receive(ev, dir)) });
                                        }
                                        _ => self.hub.refuse(&ev),
                                    }
                                }
                                continue;
                            }
                            // The edge goes down or restarts: the session itself is untouched.
                            if ev.kind == events::SESSION_REVOKED
                                && ev.payload.get("reason").and_then(|r| r.as_str()) == Some("SHUTDOWN")
                            {
                                restarting = true;
                                break Err(ClientError::Network("kurum sunucusu yeniden başlıyor".into()));
                            }
                            if matches!(
                                ev.kind.as_str(),
                                message_events::MESSAGE_DELIVERED | message_events::MESSAGE_READ
                            ) && let Some(conv) = conversation_of(&ev)
                            {
                                if receipts.is_empty() {
                                    receipts_at = tokio::time::Instant::now() + RECEIPT_GATHER;
                                }
                                receipts.insert(conv);
                            }
                            let next = alongside(&mut job, self.handle_event(ev, auto_accept.is_some())).await;
                            // Nothing was read meanwhile; that is not the peer's silence.
                            alive.seen();
                            match next {
                                Ok(Some(id)) if !queue.contains(&Work::Receive(id)) => queue.push_back(Work::Receive(id)),
                                Ok(_) => {}
                                Err(e) => break Err(e),
                            }
                        }
                    }
                };
                self.hub.detach(port);
                // A download over the edge does not need the socket: finish it before reconnecting.
                if !matches!(r, Err(ClientError::NotLoggedIn))
                    && let Some(j) = job.take().filter(|j| !j.direct)
                {
                    j.run.await;
                }
                r
            }
            .await;
            match res {
                // On a network the institution does not allow: the session waits for the way back.
                Err(e)
                    if !(e.is_retryable()
                        || matches!(e, ClientError::Network(_))
                        || e.is_api_code("address_not_allowed")) =>
                {
                    return Err(e);
                }
                _ => {}
            }
            let mut d = backoff::delay(attempt);
            if restarting {
                d += backoff::spread(Duration::from_secs(5));
            }
            self.emit(Progress::Reconnecting {
                attempt,
                delay_ms: d.as_millis() as u64,
            });
            tokio::time::sleep(d).await;
            attempt = attempt.saturating_add(1);
        }
    }

    /// React to one event. Returns a transfer waiting for this device when `auto` is set.
    async fn handle_event(&self, ev: EventEnvelope, auto: bool) -> Result<Option<Uuid>> {
        self.emit(Progress::Event {
            kind: ev.kind.clone(),
            transfer_id: ev.transfer_id,
        });
        match ev.kind.as_str() {
            events::SESSION_REVOKED => return Err(ClientError::NotLoggedIn),
            // Payload shape is not part of the contract: always pull.
            message_events::MESSAGE_NEW => {
                let _ = self.sync_messages().await;
            }
            events::POLICY_CHANGED => {
                *self.read_setting.lock().unwrap_or_else(|p| p.into_inner()) = None;
            }
            message_events::CONVERSATION_CHANGED => {
                self.emit(Progress::ConversationChanged {
                    conversation_id: conversation_of(&ev),
                });
            }
            events::TRANSFER_AVAILABLE | events::TRANSFER_CHANGED => {
                if let Some(id) = ev.transfer_id
                    && let Ok(v) = self.api.get_transfer(id).await
                {
                    self.emit(Progress::State {
                        transfer_id: id,
                        state: v.state,
                        route: v.route,
                    });
                    if self.config.device_id == Some(v.sender_device_id) {
                        self.verify_receipts(std::slice::from_ref(&v)).await;
                    }
                    if auto && self.config.device_id == Some(v.recipient_device_id) && v.state == TransferState::Queued
                    {
                        return Ok(Some(id));
                    }
                }
            }
            _ => {}
        }

        Ok(None)
    }

    /// After (re)connect: pull messages, then list journaled receives to finish and queued items.
    /// Uploads go on in `resume_uploads`; sends given up offline are cancelled.
    async fn backlog(&self, auto_accept: Option<&Path>) -> std::collections::VecDeque<Work> {
        let _ = self.sync_messages().await;
        let _ = self.close_cut_shares().await;
        let _ = self.close_unprepared().await;
        self.retire_delivered();
        self.verify_waiting_receipts().await;
        let mut work: std::collections::VecDeque<Work> = self
            .journal()
            .map(|j| j.pending().iter().map(|e| Work::Resume(e.transfer_id)).collect())
            .unwrap_or_default();
        if auto_accept.is_some()
            && let Ok(list) = self.inbox().await
        {
            work.extend(
                list.iter()
                    .filter(|t| t.state == TransferState::Queued)
                    .map(|t| Work::Receive(t.transfer_id)),
            );
        }
        work
    }

    async fn run_work(&self, w: Work, auto_accept: Option<&Path>) {
        match (w, auto_accept) {
            (Work::Resume(id), _) => {
                if let Some(Err(e)) = self.resume_receive(id).await {
                    self.report_failure(id, &e);
                }
            }
            (Work::Receive(id), Some(dir)) => {
                // It may have been received or closed while it waited in the queue.
                if self
                    .api
                    .get_transfer(id)
                    .await
                    .is_ok_and(|v| v.state == TransferState::Queued)
                {
                    self.auto_receive(id, dir).await;
                }
            }
            (Work::Receive(_), None) => {}
        }
    }

    async fn auto_receive(&self, id: Uuid, dir: &Path) {
        if self.failed.lock().unwrap().contains(&id) {
            return;
        }
        if let Err(e) = self.receive(id, dir).await {
            self.report_failure(id, &e);
        }
    }

    fn report_failure(&self, id: Uuid, e: &ClientError) {
        if matches!(
            e,
            ClientError::Crypto(_) | ClientError::UnsupportedVersion | ClientError::LocalKeyVersion { .. }
        ) {
            self.failed.lock().unwrap().insert(id);
        }
        self.emit(Progress::ReceiveFailed {
            transfer_id: id,
            code: e.code(),
            suggestion: e.suggestion_for(crate::error::Surface::Gui),
        });
    }
}

fn conversation_of(ev: &EventEnvelope) -> Option<Uuid> {
    ev.payload.get("conversationId")?.as_str()?.parse().ok()
}

/// Fill the details of a delivered file, which only the encrypted store keeps.
fn recall(e: &mut JournalEntry, meta: Option<&TransferMeta>) {
    let Some(m) = meta.filter(|_| e.file_name.is_none()) else {
        return;
    };
    e.file_name = Some(m.file_name.clone());
    e.final_path = m.saved_path.clone();
    e.file_hash = m.file_hash.clone();
    if let Some(dir) = m.saved_path.as_deref().and_then(Path::parent) {
        e.dest_dir = dir.to_owned();
    }
}

/// The unfinished copy a journal entry names, if any ([`publish::settle_copy`]).
fn settle_copy(e: &JournalEntry) -> Option<PathBuf> {
    let hash = e.file_hash.as_deref().unwrap_or_default();
    let tmp = e.temp_path.as_deref().unwrap_or(Path::new(""));
    publish::settle_copy(e.final_path.as_deref()?, e.temp_identity, tmp, e.size_bytes, hash)
}

/// True if the spool carries a `sealing.pid` of a live process.
fn sealing_alive(dir: &Path) -> bool {
    let Ok(s) = std::fs::read_to_string(dir.join("sealing.pid")) else {
        return false;
    };
    let Ok(pid) = s.trim().parse::<i32>() else { return false };
    pid > 0 && process_alive(pid as u32)
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    // SAFETY: signal 0 only checks for existence/permission.
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: handle checked for null and closed; out-pointer valid.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == STILL_ACTIVE as u32
    }
}

struct EdgeChunks<'a> {
    api: &'a ApiClient,
    id: Uuid,
    lease: Arc<Mutex<LeaseView>>,
    lost: Arc<AtomicBool>,
}

impl ChunkSource for EdgeChunks<'_> {
    async fn fetch(&mut self, n: u64) -> Result<Vec<u8>> {
        if self.lost.load(Ordering::SeqCst) {
            return Err(ClientError::State("indirme kirası kaybedildi".into()));
        }
        let lid = self.lease.lock().await.lease_id;
        self.api.get_chunk(self.id, n, lid).await
    }
}

// ------------------------------------------------------------------ local store, messaging

impl Guide {
    /// The encrypted local store (key in the KeyStore), opened on first use.
    pub fn local_store(&self) -> Result<Arc<LocalStore>> {
        let mut open = self.local.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = &*open {
            return Ok(s.clone());
        }
        let s = Arc::new(LocalStore::open(self.profile.local_store_path(), &*self.store)?);
        *open = Some(s.clone());
        Ok(s)
    }

    /// Bring the local store back after [`ClientError::LocalStore`], when the user asks for it: the
    /// readable records stay, the damaged file is kept next to the store.
    pub async fn recover_local_store(&self) -> Result<Recovery> {
        let _messages = self.msg_lock.lock().await;
        let mut open = self.local.lock().unwrap_or_else(|p| p.into_inner());
        *open = None;
        LocalStore::recover(&self.profile.local_store_path(), &*self.store)
    }

    /// Erase the message history and transfer records of this device. The key goes first: whatever
    /// a failure (or the storage hardware) leaves of the files is unreadable from then on. The
    /// plaintext of unfinished downloads goes too, saved files stay. Confirmed devices stay unless
    /// `forget_devices`. Nothing changes on the edge, and unfinished transfers cannot be continued
    /// afterwards.
    pub async fn wipe_local_messages(&self, forget_devices: bool) -> Result<()> {
        let _journal = self.journal_lock.lock().await;
        let _messages = self.msg_lock.lock().await;
        let mut open = self.local.lock().unwrap_or_else(|p| p.into_inner());
        LocalStore::erase_key(&*self.store)?;
        *open = None;
        if let Ok(mut journal) = self.journal() {
            let unfinished: Vec<Uuid> = journal.pending().iter().map(|e| e.transfer_id).collect();
            for id in unfinished {
                let _ = self.forget_receive(&mut journal, id);
            }
        }
        let mut files = vec![
            self.profile.local_store_path(),
            self.profile.cursors_path(),
            self.profile.journal_path(),
        ];
        files.extend(set_aside_copies(&self.profile.local_store_path()));
        let _peers = forget_devices.then(Peers::writing);
        let _trust = forget_devices.then(TrustStore::writing);
        if forget_devices {
            files.extend([self.profile.trust_path(), self.profile.peers_path()]);
        }
        for path in files {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        match std::fs::remove_dir_all(self.profile.tmp_dir()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        Ok(crate::fsutil::private_dir(&self.profile.tmp_dir())?)
    }

    /// Messages that arrived but could not be verified on this device. They are never shown or
    /// acknowledged; a UI tells the user how many there are.
    pub fn failed_message_count(&self) -> Result<usize> {
        Ok(self.local_state()?.failed.len())
    }

    pub fn local_state(&self) -> Result<Arc<LocalState>> {
        self.local_store()?.load()
    }

    fn record_transfer(&self, m: TransferMeta) -> Result<()> {
        self.local_store()?.append(&[LocalRecord::Transfer(m)])
    }

    /// Change the stored record of a transfer; without one nothing happens.
    fn update_transfer(&self, id: Uuid, change: impl FnOnce(&mut TransferMeta)) -> Result<()> {
        match self.local_state()?.transfers.get(&id).cloned() {
            Some(mut m) => {
                change(&mut m);
                self.record_transfer(m)
            }
            None => Ok(()),
        }
    }

    fn update_transfer_or(
        &self,
        id: Uuid,
        new: impl FnOnce() -> TransferMeta,
        change: impl FnOnce(&mut TransferMeta),
    ) -> Result<()> {
        let mut m = self.local_state()?.transfers.get(&id).cloned().unwrap_or_else(new);
        change(&mut m);
        self.record_transfer(m)
    }

    /// Check the receipts of delivered transfers this device sent, once each, against what it
    /// sealed: "delivered" is the edge's word until the recipient's signature confirms it. The
    /// result is in [`TransferMeta::receipt`]; it stays `None` for transfers sent by a version that
    /// kept nothing to compare with, and while the receipt cannot be fetched.
    pub async fn verify_receipts(&self, sent: &[TransferView]) {
        if !sent.iter().any(|v| v.state == TransferState::Delivered) {
            return;
        }
        let Ok(st) = self.local_state() else { return };
        for v in sent.iter().filter(|v| v.state == TransferState::Delivered) {
            let Some(m) = st.transfers.get(&v.transfer_id) else {
                continue;
            };
            let (None, Some(hash), Some(key), Some(device)) =
                (m.receipt, &m.envelope_hash, &m.recipient_sign_key, m.peer_device_id)
            else {
                continue;
            };
            let Ok(r) = self.api.get_receipt(v.transfer_id).await else {
                continue;
            };
            let ok = guide_crypto::verify_receipt(&r.receipt, key, v.transfer_id, hash, device).is_ok();
            let check = if ok {
                ReceiptCheck::Verified
            } else {
                ReceiptCheck::Invalid
            };
            // The record as it is now: it may have changed or been erased during the request.
            let _ = self.update_transfer(v.transfer_id, |m| m.receipt = Some(check));
        }
    }

    /// Receipts of transfers that were delivered while this device was away.
    async fn verify_waiting_receipts(&self) {
        let waiting = self.local_state().is_ok_and(|st| {
            st.transfers
                .values()
                .any(|m| m.receipt.is_none() && m.envelope_hash.is_some())
        });
        if waiting && let Ok(sent) = self.outbox().await {
            self.verify_receipts(&sent).await;
        }
    }

    /// Best-effort `reject {reason: INTEGRITY_FAILED}`; never masks the original error.
    async fn report_integrity(&self, id: Uuid, e: &ClientError) {
        if matches!(e, ClientError::Crypto(guide_crypto::CryptoError::WrongRecipient)) {
            return;
        }
        if let Ok(v) = self.api.get_transfer(id).await
            && !v.state.is_terminal()
        {
            let _ = self
                .api
                .reject_with(id, v.version, Some(RejectReason::IntegrityFailed))
                .await;
        }
    }

    fn my_user(&self) -> Result<Uuid> {
        self.config
            .user_id
            .ok_or_else(|| ClientError::Profile("kullanıcı kimliği bilinmiyor; önce giriş yapın".into()))
    }

    fn me<'a>(&self, keys: &'a DeviceKeys) -> Result<Me<'a>> {
        Ok(Me {
            user_id: self.my_user()?,
            device_id: self.my_device()?,
            key_version: self.config.key_version,
            keys,
        })
    }

    /// Conversations with locally tracked unread counts, newest activity first.
    pub async fn conversations(&self) -> Result<Vec<ChatSummary>> {
        let list = self.api.conversations().await?;
        let stored = self.local_state();
        let readable = stored.is_ok();
        let st = stored.unwrap_or_default();
        let changed: Vec<LocalRecord> = list
            .iter()
            .filter(|v| {
                st.conversations
                    .get(&v.conversation_id)
                    .is_none_or(|o| o.version != v.version || o.title != v.title || o.members != v.members)
            })
            .map(|v| {
                let mut v = v.clone();
                v.unread = 0;
                LocalRecord::Conversation(v)
            })
            .collect();
        // The new list replaces the stored one, which may show an earlier membership, only once that
        // is on record.
        if readable && let Ok(me) = self.my_user() {
            let noted = self.note_peers(|p| {
                list.iter().fold(false, |changed, v| {
                    let first = st.conversations.get(&v.conversation_id).unwrap_or(v);
                    p.note(first, me) | p.note(v, me) | changed
                })
            });
            let _ = noted.and_then(|()| self.local_store()?.append(&changed));
        }
        let mut out: Vec<ChatSummary> = list
            .into_iter()
            .map(|v| {
                let id = v.conversation_id;
                let last_text = st.conversation(id).last().map(|m| m.text.clone());
                ChatSummary {
                    unread: st.unread(id),
                    view: v,
                    last_text,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            b.view
                .last_message_at
                .cmp(&a.view.last_message_at)
                .then(b.view.created_at.cmp(&a.view.created_at))
        });
        Ok(out)
    }

    /// Change `peers.json`; `change` says whether there is anything to write.
    fn note_peers(&self, change: impl FnOnce(&mut Peers) -> bool) -> Result<()> {
        let path = self.profile.peers_path();
        let _writing = Peers::writing();
        let mut peers = Peers::load(&path)?;
        if change(&mut peers) {
            peers.save(&path)?;
        }
        Ok(())
    }

    /// The people of `conv` as this device saw them before there was a `peers.json` (v0.1.1): a
    /// chat that is only new to that file is not seen for the first time.
    fn recall_peers(&self, conv: Uuid) -> Result<()> {
        if Peers::load(&self.profile.peers_path())?.knows(conv) {
            return Ok(());
        }
        let me = self.my_user()?;
        match self.local_state()?.conversations.get(&conv) {
            Some(v) => self.note_peers(|p| !p.knows(conv) && p.note(v, me)),
            None => Ok(()),
        }
    }

    pub async fn create_direct(&self, user_id: Uuid) -> Result<ConversationView> {
        let v = self
            .api
            .create_conversation(&CreateConversationRequest {
                kind: ConversationKind::Direct,
                member_user_ids: vec![user_id],
                title: None,
            })
            .await?;
        // The user chose this person: that, not the edge's answer, is who the chat is with.
        self.note_peers(|p| p.chosen(v.conversation_id, user_id))?;
        Ok(v)
    }

    pub async fn create_group(&self, title: &str, members: Vec<Uuid>) -> Result<ConversationView> {
        let title = title.trim();
        if title.is_empty() || title.chars().count() > MAX_GROUP_TITLE_CHARS {
            return Err(ClientError::Other(format!(
                "grup adı 1–{MAX_GROUP_TITLE_CHARS} karakter olmalı"
            )));
        }
        if members.len() + 1 > MAX_GROUP_MEMBERS {
            return Err(ClientError::Other(format!(
                "grup en çok {MAX_GROUP_MEMBERS} üyeli olabilir"
            )));
        }
        let me = self.my_user()?;
        let v = self
            .api
            .create_conversation(&CreateConversationRequest {
                kind: ConversationKind::Group,
                member_user_ids: members.clone(),
                title: Some(title.into()),
            })
            .await?;
        // The group exists by now; an error here would only make the user found it twice.
        let _ = self.note_peers(|p| p.founded(v.conversation_id, me, &members));
        Ok(v)
    }

    pub async fn conversation(&self, id: Uuid) -> Result<ConversationView> {
        self.api.conversation(id).await
    }

    /// Owner only; version-checked (re-reads once on 409).
    pub async fn update_members(
        &self,
        id: Uuid,
        add: Vec<Uuid>,
        remove: Vec<Uuid>,
        title: Option<String>,
    ) -> Result<ConversationView> {
        for attempt in 0..2 {
            let cur = self.api.conversation(id).await?;
            let req = UpdateMembersRequest {
                expected_version: cur.version,
                add_user_ids: add.clone(),
                remove_user_ids: remove.clone(),
                title: title.clone(),
            };
            match self.api.update_members(id, &req).await {
                Err(e) if attempt == 0 && e.status() == Some(409) => continue,
                r => {
                    let v = r?;
                    // Adding someone here is the user's approval of them.
                    let _ = self
                        .recall_peers(id)
                        .and_then(|()| self.note_peers(|p| p.joined(id, &add)));
                    return Ok(v);
                }
            }
        }
        unreachable!()
    }

    pub async fn leave_conversation(&self, id: Uuid) -> Result<()> {
        self.api.leave_conversation(id).await
    }

    /// Resolve a user by user id, username-like display name or device name (directory).
    pub async fn resolve_user(&self, who: &str) -> Result<(Uuid, String)> {
        if let Ok(id) = who.parse::<Uuid>() {
            return Ok((id, who.into()));
        }
        let mut m: Vec<(Uuid, String)> = self
            .api
            .directory()
            .await?
            .into_iter()
            .filter(|e| e.display_name.eq_ignore_ascii_case(who) || e.device_name.eq_ignore_ascii_case(who))
            .map(|e| (e.user_id, e.display_name))
            .collect();
        m.sort();
        m.dedup();
        match m.len() {
            1 => Ok(m.remove(0)),
            0 => Err(ClientError::NotFound(format!("'{who}' dizinde bulunamadı"))),
            _ => Err(ClientError::Other(format!(
                "'{who}' birden çok kullanıcıyla eşleşti; kullanıcı kimliği verin"
            ))),
        }
    }

    /// Seal for every active device of every member (own devices included) after TOFU,
    /// post with the re-seal rule (see `messaging`), store the sent copy locally.
    pub async fn send_message(
        &self,
        conv: Uuid,
        text: &str,
        reply_to: Option<Uuid>,
        transfer_ids: Vec<Uuid>,
        approvals: &Approvals,
    ) -> Result<StoredMessage> {
        let plain = MessagePlain {
            text: text.to_owned(),
            reply_to,
            transfer_ids,
        };
        self.send_plain(conv, plain, approvals, &mut |_| Ok(())).await
    }

    async fn send_plain(
        &self,
        conv: Uuid,
        plain: MessagePlain,
        approvals: &Approvals,
        before_post: &mut (dyn FnMut(&SealedMessage) -> Result<()> + Send),
    ) -> Result<StoredMessage> {
        let keys = self.keys()?;
        let me = self.me(&keys)?;
        self.recall_peers(conv)?;
        let trust = self.profile.trust_path();
        let (v, sealed) = messaging::send_sealed(&*self.api, &trust, &me, approvals, conv, &plain, before_post).await?;
        let counts = (v.delivered_devices, v.recipient_devices);
        let m = sent_message(&sealed.body.header, plain, &keys, v.received_at, counts);
        self.keep_sent(&m);
        self.emit(Progress::MessageSent {
            conversation_id: conv,
            message_id: m.message_id,
        });
        Ok(m)
    }

    /// The edge has accepted `m`: a local write error must not look like a failed send (the user
    /// would send it twice). The next `sync_conversation` stores the message from the edge.
    fn keep_sent(&self, m: &StoredMessage) {
        let read = LocalRecord::Read {
            conversation_id: m.conversation_id,
            up_to: m.received_at.clone(),
        };
        let _ = self
            .local_store()
            .and_then(|local| local.append(&[LocalRecord::Message(m.clone()), read]));
    }

    /// Check a conversation's device set for fingerprints that need confirmation, without sending.
    pub async fn conversation_trust(&self, conv: Uuid) -> Result<Vec<PendingTrust>> {
        let keys = self.keys()?;
        let me = self.me(&keys)?;
        self.recall_peers(conv)?;
        let devs = messaging::devices_of(&*self.api, conv).await?;
        match messaging::check_conversation(&*self.api, &self.profile.trust_path(), &devs, &me, &[], false).await {
            Ok(()) => Ok(vec![]),
            Err(ClientError::TrustRequired(p)) => Ok(p),
            Err(e) => Err(e),
        }
    }

    /// Share a file in a conversation: one normal transfer per recipient device (own other
    /// devices included, this device excluded), then one message carrying their ids.
    ///
    /// A device that cannot be served does not stop the others: its transfer is cancelled and it is
    /// listed in [`SharedFile::missed`]. When no other member gets the file, or the message cannot
    /// be sent, every copy is cancelled and the error returned, so trying again sends no duplicate.
    pub async fn share_file_in_conversation(
        &self,
        conv: Uuid,
        path: &Path,
        text: &str,
        approvals: &Approvals,
    ) -> Result<SharedFile> {
        let keys = self.keys()?;
        let my_device = self.my_device()?;
        let me = self.me(&keys)?;
        self.recall_peers(conv)?;
        let devs = messaging::devices_of(&*self.api, conv).await?;
        messaging::check_conversation(&*self.api, &self.profile.trust_path(), &devs, &me, approvals, true).await?;
        let targets: Vec<&DirectoryEntry> = devs.devices.iter().filter(|d| d.device_id != my_device).collect();
        if targets.is_empty() {
            return Err(ClientError::NoRecipientDevice);
        }
        let (mut created, mut missed) = (vec![], vec![]);
        let mut failure: Option<ClientError> = None;
        let before = self.local_state().ok().and_then(|st| {
            let last = st.conversation(conv).into_iter().rfind(|m| m.outgoing)?;
            Some(last.message_id)
        });
        let mut marker = ShareMarker::new(&self.profile.tmp_dir(), conv, before);
        for d in &targets {
            if failure.as_ref().is_some_and(|e| !concerns_one_device(e)) {
                missed.push((*d).clone());
                continue;
            }
            // Already confirmed by the conversation TOFU above.
            match self.begin_send(d, TrustDecision::default(), path, Some(conv)).await {
                Ok(h) => {
                    if let Err(e) = marker.add(h.transfer.transfer_id) {
                        failure = Some(e);
                    }
                    created.push((*d, h));
                }
                Err(e) => {
                    missed.push((*d).clone());
                    failure = Some(e);
                }
            }
        }
        let (mut sent, mut open) = (vec![], vec![]);
        for (d, h) in created {
            let id = h.transfer.transfer_id;
            if failure.as_ref().is_none_or(concerns_one_device) {
                match self.finish_send(h).await {
                    Ok(_) => {
                        sent.push((d, id));
                        continue;
                    }
                    Err(e) => failure = Some(e),
                }
            }
            open.push(id);
            missed.push(d.clone());
        }
        let online = |e: Option<&ClientError>| !matches!(e, Some(ClientError::Network(_)));
        let others = |d: &DirectoryEntry| d.user_id != me.user_id;
        let nobody = sent.is_empty() || (targets.iter().any(|d| others(d)) && !sent.iter().any(|(d, _)| others(d)));
        if let Some(e) = failure {
            if nobody {
                open.extend(sent.iter().map(|(_, id)| *id));
            }
            for id in open {
                self.abandon(id, online(Some(&e))).await;
            }
            if nobody {
                marker.finish();
                return Err(e);
            }
        }
        let ids: Vec<Uuid> = sent.iter().map(|(_, id)| *id).collect();
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let text = if text.trim().is_empty() {
            format!("📎 {name}")
        } else {
            text.to_owned()
        };
        let plain = MessagePlain {
            text,
            reply_to: None,
            transfer_ids: ids.clone(),
        };
        let sent = self
            .send_plain(conv, plain, approvals, &mut |m| marker.sending(m))
            .await;
        let shared = match sent {
            Ok(message) => Ok(SharedFile { message, missed }),
            Err(e) => {
                if marker.share.message.is_some() {
                    match self.share_fate(&marker.share).await {
                        ShareFate::Sent(Some(message)) => {
                            marker.finish();
                            return Ok(SharedFile {
                                message: *message,
                                missed,
                            });
                        }
                        ShareFate::Unsent if !answer_lost(&e) => {}
                        // It may still arrive: `close_cut_shares` settles it.
                        _ => return Err(e),
                    }
                }
                for id in ids {
                    self.abandon(id, online(Some(&e))).await;
                }
                Err(e)
            }
        };
        marker.finish();
        shared
    }

    /// Pull pending messages for this device, verify, store, ack.
    pub async fn sync_messages(&self) -> Result<SyncReport> {
        let _g = self.msg_lock.lock().await;
        let keys = self.keys()?;
        let local = self.local_store()?;
        let r = messaging::sync_pending(&*self.api, &local, &self.profile.trust_path(), &self.me(&keys)?).await?;
        if !r.new_messages.is_empty() || !r.failed.is_empty() {
            self.emit(Progress::MessagesSynced {
                new: r.new_messages.clone(),
                conversations: r.conversations.clone(),
                failed: r.failed.len(),
            });
        }
        Ok(r)
    }

    /// Pull a conversation's history (also refreshes delivery counts of known messages).
    pub async fn sync_conversation(&self, conv: Uuid) -> Result<SyncReport> {
        let _g = self.msg_lock.lock().await;
        let keys = self.keys()?;
        let r = messaging::sync_conversation(
            &*self.api,
            &*self.local_store()?,
            &self.profile.trust_path(),
            &self.me(&keys)?,
            conv,
        )
        .await?;
        // Purged ciphertext is no longer in the page: delivery and read state come from here.
        let _ = self.refresh_receipts(conv).await;
        // Only on change: a UI answers this event by opening the chat, which syncs again.
        if !r.new_messages.is_empty() || !r.failed.is_empty() {
            self.emit(Progress::MessagesSynced {
                new: r.new_messages.clone(),
                conversations: vec![conv],
                failed: r.failed.len(),
            });
        }
        Ok(r)
    }

    /// Local messages of a conversation, oldest first, with the senders as they stand now
    /// ([`messaging::current_trust`]).
    pub fn conversation_messages(&self, conv: Uuid) -> Result<Vec<StoredMessage>> {
        let trust = TrustStore::load(&self.profile.trust_path())?;
        let st = self.local_state()?;
        let shown = st.conversation(conv).into_iter().map(|m| StoredMessage {
            sender_trust: messaging::current_trust(&trust, m),
            ..m.clone()
        });
        Ok(shown.collect())
    }

    /// Organisation policy and own preference for read receipts (cached; refreshed on `policy.changed`).
    pub async fn read_receipts(&self) -> Result<ReadReceiptsSetting> {
        if let Some(s) = *self.read_setting.lock().unwrap_or_else(|p| p.into_inner()) {
            return Ok(s);
        }
        let s = self.api.me().await?.read_receipts.unwrap_or(ReadReceiptsSetting {
            enabled: false,
            organization_enabled: false,
        });
        *self.read_setting.lock().unwrap_or_else(|p| p.into_inner()) = Some(s);
        Ok(s)
    }

    pub async fn set_read_receipts(&self, enabled: bool) -> Result<ReadReceiptsSetting> {
        let s = self.api.update_preferences(enabled).await?;
        *self.read_setting.lock().unwrap_or_else(|p| p.into_inner()) = Some(s);
        Ok(s)
    }

    /// Pull delivery and read state of own messages and store what changed.
    pub async fn refresh_receipts(&self, conv: Uuid) -> Result<()> {
        let r = self.api.receipts(conv).await?;
        let st = self.local_state()?;
        let recs: Vec<LocalRecord> = r
            .receipts
            .into_iter()
            .filter(|x| {
                st.messages.get(&x.message_id).is_some_and(|m| {
                    (
                        m.delivered_devices,
                        m.recipient_devices,
                        m.read_users,
                        m.recipient_users,
                    ) != (
                        x.delivered_devices,
                        x.recipient_devices,
                        x.read_users,
                        x.recipient_users,
                    )
                })
            })
            .map(|x| LocalRecord::Receipt {
                message_id: x.message_id,
                delivered: x.delivered_devices,
                total: x.recipient_devices,
                read_users: x.read_users,
                recipient_users: x.recipient_users,
            })
            .collect();
        if !recs.is_empty() {
            self.local_store()?.append(&recs)?;
            self.emit(Progress::ReceiptsChanged { conversation_id: conv });
        }
        Ok(())
    }

    /// Tell the edge the open conversation has been read, once per new incoming message and only
    /// when policy and preference allow. Callers invoke it only while the chat is on screen and the
    /// app is in the foreground; failures (offline, policy) are left for the next open.
    pub async fn report_read(&self, conv: Uuid) -> Result<bool> {
        let st = self.local_state()?;
        let me = self.my_user()?;
        let Some(last_in) = st
            .conversation(conv)
            .into_iter()
            .rfind(|m| m.sender_user_id != me)
            .cloned()
        else {
            return Ok(false);
        };
        if st.reported.get(&conv).is_some_and(|r| !later(&last_in.received_at, r)) {
            return Ok(false);
        }
        if !self.read_receipts().await?.effective() {
            return Ok(false);
        }
        self.api.read_messages(conv, last_in.message_id).await?;
        self.local_store()?.append(&[LocalRecord::ReadReported {
            conversation_id: conv,
            up_to: last_in.received_at,
        }])?;
        Ok(true)
    }

    pub fn mark_read(&self, conv: Uuid) -> Result<()> {
        let st = self.local_state()?;
        if let Some(last) = st.conversation(conv).last()
            && st.read.get(&conv).is_none_or(|mark| later(&last.received_at, mark))
        {
            self.local_store()?.append(&[LocalRecord::Read {
                conversation_id: conv,
                up_to: last.received_at.clone(),
            }])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
