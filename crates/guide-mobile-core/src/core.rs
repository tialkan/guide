//! `GuideCore`: the mobile counterpart of `guide-desktop`'s worker. One object per profile; it
//! owns a small tokio runtime, so Swift/Kotlin can await its methods from any executor.

// `guide_client::ClientError` is large by design (typed edge errors); the closure only forwards
// it to `spawn_blocking`, once per user action (same as guide-desktop's worker).
#![allow(clippy::result_large_err)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use guide_client::keystore::{
    ITEM_DEVICE_KEYS, ITEM_ENROLLMENT_ID, ITEM_POLL_SECRET, ITEM_REFRESH, ITEM_TLS_CSR_NEXT, ITEM_TLS_KEY,
    ITEM_TLS_KEY_NEXT,
};
use guide_client::localstore::{LocalRecord, LocalState};
use guide_client::profile::TrustStore;
use guide_client::{ChatSummary, ClientError, Guide, KeyStore, Profile, Progress, TrustDecision};
use guide_contracts::{EnrollmentState, TransferView};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::Mutex;
use tokio::task::{AbortHandle, JoinHandle};
use uuid::Uuid;

use crate::model::*;
use crate::store::{PlatformKeyStore, SecretStore};

/// File name of the institution CA inside the profile (public data).
const CA_FILE: &str = "edge-ca.pem";

/// Signing out is done on the phone; the edge gets this long to hear of it.
const LOGOUT_WAIT: Duration = Duration::from_secs(5);

// One long-lived value per profile; boxing the large variant would only add an indirection.
#[allow(clippy::large_enum_variant)]
enum Session {
    None,
    /// Opened for the wizard (enroll/poll need `&mut Guide`).
    Owned(Guide),
    Live(Arc<Guide>, Vec<JoinHandle<()>>),
}

struct Inner {
    profile: Profile,
    store: Arc<dyn KeyStore>,
    listener: Arc<dyn EventListener>,
    session: Mutex<Session>,
    /// One sign-in at a time: the apps retry `restore_session` in the background, and a password
    /// `login` must not race it for the stored refresh token.
    auth: Mutex<()>,
    /// Opened to read the local history while there is no session (`Inner::reader`).
    offline: Mutex<Option<Arc<Guide>>>,
    /// Transfers the app has asked for and waits for; they hold their own `Guide`.
    jobs: std::sync::Mutex<Vec<AbortHandle>>,
    /// Counts sign-outs, so that a `restore_session` under way does not undo one.
    signed_out: AtomicU64,
    /// Tests: shift of the clock that decides about the certificate, in seconds.
    clock_offset: AtomicI64,
}

#[derive(uniffi::Object)]
pub struct GuideCore {
    rt: Option<tokio::runtime::Runtime>,
    inner: Arc<Inner>,
}

impl Drop for GuideCore {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl Inner {
    fn emit(&self, e: CoreEvent) {
        self.listener.on_event(e);
    }

    fn step(&self) -> SetupStep {
        match self.profile.load_config() {
            Err(_) => SetupStep::Institution,
            Ok(c) => match (self.profile.cert_path().exists(), c.device_id.is_some()) {
                (false, true) => SetupStep::Awaiting,
                (_, false) => SetupStep::Enroll,
                (true, true) => SetupStep::Login,
            },
        }
    }

    async fn open(self: &Arc<Self>) -> Result<Guide, CoreError> {
        let me = self.clone();
        // No `with_p2p`: GUIDE_P2P=off is fixed on mobile (ADR 0011).
        Ok(Guide::open(self.profile.clone(), self.store.clone())
            .await?
            .with_progress(Arc::new(move |p: &Progress| {
                if let Some(e) = event(p) {
                    me.emit(e)
                }
            }))
            .with_clock_offset(self.clock_offset.load(Ordering::Relaxed)))
    }

    async fn live(&self) -> Result<Arc<Guide>, CoreError> {
        match &*self.session.lock().await {
            Session::Live(g, _) => Ok(g.clone()),
            _ => Err(CoreError::NotLoggedIn),
        }
    }

    /// The guide to read this device's store with. `true`: signed in. Without a session (no network
    /// yet) the history is readable only while the profile is not signed out, that is, while its
    /// refresh token is stored.
    async fn reader(self: &Arc<Self>) -> Result<(Arc<Guide>, bool), CoreError> {
        if let Ok(g) = self.live().await {
            return Ok((g, true));
        }
        let mut offline = self.offline.lock().await;
        if self.step() != SetupStep::Login || self.store.get(ITEM_REFRESH)?.is_none() {
            *offline = None;
            return Err(CoreError::NotLoggedIn);
        }
        let g = match &*offline {
            Some(g) => g.clone(),
            None => offline.insert(Arc::new(self.open().await?)).clone(),
        };
        Ok((g, false))
    }

    /// Stop the transfers the app waits for: with the session or the store gone they would only
    /// write to what is being removed.
    fn stop_jobs(&self) {
        for j in self.jobs.lock().unwrap_or_else(|p| p.into_inner()).drain(..) {
            j.abort();
        }
    }

    /// The history of one user is not opened to another who enrolls on the same phone.
    fn same_user(&self, username: &str) -> Result<(), CoreError> {
        let Some(old) = self.profile.load_config()?.username else {
            return Ok(());
        };
        if old.to_lowercase() == username.trim().to_lowercase() || !self.profile.local_store_path().exists() {
            return Ok(());
        }
        Err(CoreError::Failed {
            code: "OTHER_USER".into(),
            message: format!("bu telefonda {old} kullanıcısının mesajları duruyor"),
            suggestion: format!(
                "Bu telefonda {old} kullanıcısının mesajları duruyor. Aynı kullanıcı adıyla devam edin ya da önce bu mesajları silin."
            ),
        })
    }

    /// [`Inner::open`] before a new enrollment. Keys or a certificate that cannot be read any more
    /// must not stand in its way: it replaces them.
    async fn open_for_reenroll(self: &Arc<Self>) -> Result<Guide, CoreError> {
        match self.open().await {
            // Locked for the moment, not lost.
            Err(CoreError::Failed {
                code,
                message,
                suggestion,
            }) if code == "KEYSTORE_UNAVAILABLE" => {
                return Err(CoreError::Failed {
                    code,
                    message,
                    suggestion,
                });
            }
            Err(_) => {}
            opened => return opened,
        }
        for item in [
            ITEM_DEVICE_KEYS,
            ITEM_TLS_KEY,
            ITEM_TLS_KEY_NEXT,
            ITEM_TLS_CSR_NEXT,
            ITEM_REFRESH,
        ] {
            self.store.delete(item)?;
        }
        match std::fs::remove_file(self.profile.cert_path()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(ClientError::from(e).into()),
            _ => {}
        }
        self.open().await
    }

    /// Realtime pump plus the resume of unfinished receipts/uploads from an earlier run.
    fn start_background(self: &Arc<Self>, g: &Arc<Guide>) -> Vec<JoinHandle<()>> {
        let (w, me) = (g.clone(), self.clone());
        let watch = tokio::spawn(async move {
            let r = w.watch(None).await;
            me.emit(CoreEvent::SessionEnded {
                error: r.as_ref().err().map(|e| e.to_string()),
                code: r.err().map(|e| e.code()),
            });
        });
        let (w, me) = (g.clone(), self.clone());
        let resume = tokio::spawn(async move {
            for (_, r) in w.resume().await {
                if let Err(e) = r {
                    me.emit(CoreEvent::BackgroundError {
                        code: e.code(),
                        message: e.suggestion_for(guide_client::Surface::Gui).into(),
                    });
                }
            }
        });
        vec![watch, resume]
    }

    /// `s` is the held session lock: a `logout` that waits for it must find the new session.
    async fn go_live(self: &Arc<Self>, s: &mut Session, g: Guide) -> Arc<Guide> {
        let g = Arc::new(g);
        let tasks = self.start_background(&g);
        let old = std::mem::replace(s, Session::Live(g.clone(), tasks));
        end(old);
        *self.offline.lock().await = None;
        g
    }

    /// The CA path in config.json is absolute; the app container path can change between
    /// installs/restores (iOS), so it is pointed back at the profile's own copy.
    fn fix_ca_path(&self) -> Result<(), CoreError> {
        let ca = self.profile.dir.join(CA_FILE);
        if let Ok(mut c) = self.profile.load_config()
            && c.ca_path != ca
            && ca.exists()
        {
            c.ca_path = ca;
            self.profile.save_config(&c)?;
        }
        Ok(())
    }
}

/// Stop a live session's background tasks (dropping a `JoinHandle` does not abort it).
fn end(s: Session) -> Option<Arc<Guide>> {
    match s {
        Session::Live(g, tasks) => {
            for t in tasks {
                t.abort();
            }
            Some(g)
        }
        _ => None,
    }
}

/// Whether this device still has work to do for the transfer.
fn unfinished(g: &Guide, v: &TransferView, direction: Direction) -> bool {
    match direction {
        Direction::Outgoing => guide_client::spool::envelope_path(&g.profile.send_spool(v.transfer_id)).exists(),
        Direction::Incoming => g
            .journal()
            .is_ok_and(|j| j.pending().iter().any(|e| e.transfer_id == v.transfer_id)),
    }
}

fn describe(g: &Guide, v: TransferView, direction: Direction) -> TransferInfo {
    let st = g.local_state().unwrap_or_default();
    let open = unfinished(g, &v, direction);
    let meta = st.transfers.get(&v.transfer_id);
    TransferInfo::new(v, direction, meta, open)
}

/// The connection was lost, but the sealed file is on this device and `watch` finishes the upload:
/// an app that sends the file again would deliver it twice.
fn upload_error(g: &Guide, id: Uuid, e: ClientError) -> CoreError {
    if !e.is_retryable() || !guide_client::spool::envelope_path(&g.profile.send_spool(id)).exists() {
        return e.into();
    }
    CoreError::Failed {
        code: "UPLOAD_INTERRUPTED".into(),
        message: format!("yükleme yarıda kaldı: {e}"),
        suggestion: "Bağlantı koptu. Dosya hazır, bağlantı gelince yükleme kendiliğinden sürer. Yeniden göndermeyin."
            .into(),
    }
}

/// The chats as this device last knew them, newest first.
fn local_chats(st: &LocalState, me: Option<Uuid>) -> Vec<Chat> {
    let mut chats: Vec<Chat> = st
        .conversations
        .values()
        .filter(|v| me.is_none_or(|me| v.members.iter().any(|m| m.user_id == me)))
        .map(|v| {
            let id = v.conversation_id;
            let last = st
                .conversation(id)
                .last()
                .map(|m| (m.received_at.clone(), m.text.clone()));
            let (at, last_text) = last.unzip();
            let mut view = v.clone();
            // The stored view is only renewed when title or members change.
            view.last_message_at = view.last_message_at.max(at);
            Chat::from(ChatSummary {
                unread: st.unread(id),
                view,
                last_text,
            })
        })
        .collect();
    chats.sort_by(|a, b| b.last_message_at.cmp(&a.last_message_at));
    chats
}

/// Chats the edge no longer lists for this user must not come back in [`local_chats`]: their stored
/// view loses this user. One that is listed again is stored anew by `Guide::conversations`.
fn forget_left(g: &Guide, listed: &[ChatSummary]) -> guide_client::Result<()> {
    let Some(me) = g.config.user_id else { return Ok(()) };
    let left: Vec<LocalRecord> = g
        .local_state()?
        .conversations
        .values()
        .filter(|v| v.members.iter().any(|m| m.user_id == me))
        .filter(|v| !listed.iter().any(|c| c.view.conversation_id == v.conversation_id))
        .map(|v| {
            let mut v = v.clone();
            v.members.retain(|m| m.user_id != me);
            LocalRecord::Conversation(v)
        })
        .collect();
    if left.is_empty() {
        return Ok(());
    }
    g.local_store()?.append(&left)
}

fn chat_list(g: &Guide, chats: Vec<Chat>, stale: bool, problem: Option<ClientError>) -> ChatList {
    ChatList {
        chats,
        stale,
        problem: problem.map(SyncProblem::from),
        failed_messages: g.failed_message_count().unwrap_or(0) as u64,
    }
}

fn messages(g: &Guide, conv: Uuid) -> Result<Vec<Message>, CoreError> {
    Ok(g.conversation_messages(conv)?.into_iter().map(Message::from).collect())
}

async fn done<T>(task: JoinHandle<Result<T, CoreError>>) -> Result<T, CoreError> {
    task.await.map_err(|e| {
        if e.is_cancelled() {
            CoreError::Failed {
                code: "CANCELLED".into(),
                message: "aktarım durduruldu".into(),
                suggestion: "Aktarım durduruldu.".into(),
            }
        } else {
            CoreError::Failed {
                code: "INTERNAL".into(),
                message: format!("çekirdek görevi yarıda kaldı: {e}"),
                suggestion: "Uygulamayı yeniden açın.".into(),
            }
        }
    })?
}

impl GuideCore {
    /// Tests: shift the clock that decides whether the certificate is due for renewal.
    #[doc(hidden)]
    pub fn set_clock_offset(&self, seconds: i64) {
        self.inner.clock_offset.store(seconds, Ordering::Relaxed);
    }

    /// Run `f` on the core's runtime; the returned future is executor-agnostic.
    async fn run<T, F, Fut>(&self, f: F) -> Result<T, CoreError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Inner>) -> Fut,
        Fut: Future<Output = Result<T, CoreError>> + Send + 'static,
    {
        done(self.spawn(f)).await
    }

    /// [`GuideCore::run`] for a transfer: ends early when the user signs out or erases the store.
    async fn run_transfer<T, F, Fut>(&self, f: F) -> Result<T, CoreError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Inner>) -> Fut,
        Fut: Future<Output = Result<T, CoreError>> + Send + 'static,
    {
        let task = self.spawn(f);
        {
            let mut jobs = self.inner.jobs.lock().unwrap_or_else(|p| p.into_inner());
            jobs.retain(|j| !j.is_finished());
            jobs.push(task.abort_handle());
        }
        done(task).await
    }

    fn spawn<T, F, Fut>(&self, f: F) -> JoinHandle<Result<T, CoreError>>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Inner>) -> Fut,
        Fut: Future<Output = Result<T, CoreError>> + Send + 'static,
    {
        let rt = self.rt.as_ref().expect("runtime lives until drop");
        rt.spawn(f(self.inner.clone()))
    }
}

#[uniffi::export]
impl GuideCore {
    /// `profiles_dir`: app-private directory (iOS Application Support, Android `filesDir`); the
    /// profile lives in `<profiles_dir>/profiles/<profile>`. Secrets go only to `store`.
    #[uniffi::constructor]
    pub fn new(
        profiles_dir: String,
        profile: String,
        store: Arc<dyn SecretStore>,
        listener: Arc<dyn EventListener>,
    ) -> Result<Arc<Self>, CoreError> {
        let profile = Profile::open_in(Path::new(&profiles_dir), &profile)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("guide-core")
            .enable_all()
            .build()
            .map_err(|e| CoreError::Failed {
                code: "INTERNAL".into(),
                message: format!("çalışma zamanı başlatılamadı: {e}"),
                suggestion: "Uygulamayı yeniden açın.".into(),
            })?;
        let inner = Arc::new(Inner {
            profile,
            store: Arc::new(PlatformKeyStore(store)),
            listener,
            session: Mutex::new(Session::None),
            auth: Mutex::new(()),
            offline: Mutex::new(None),
            jobs: Default::default(),
            signed_out: AtomicU64::new(0),
            clock_offset: AtomicI64::new(0),
        });
        inner.fix_ca_path()?;
        Ok(Arc::new(Self { rt: Some(rt), inner }))
    }

    /// Wizard step and public profile data, from files only (the secret store is not touched).
    pub async fn status(&self) -> Result<ProfileStatus, CoreError> {
        self.run(|i| async move {
            let c = i.profile.load_config().ok();
            let logged_in = matches!(&*i.session.lock().await, Session::Live(..));
            let life = std::fs::read(i.profile.cert_path())
                .ok()
                .and_then(|pem| guide_client::tls::cert_life(&pem).ok());
            let now = OffsetDateTime::now_utc().unix_timestamp() + i.clock_offset.load(Ordering::Relaxed);
            Ok(ProfileStatus {
                step: i.step(),
                edge_url: c.as_ref().map(|c| c.edge_url.clone()),
                username: c.as_ref().and_then(|c| c.username.clone()),
                device_id: c.as_ref().and_then(|c| c.device_id.map(|d| d.to_string())),
                device_fingerprint: c
                    .as_ref()
                    .and_then(|c| c.device_fingerprint.as_deref().map(guide_client::group_fingerprint)),
                logged_in,
                user_id: c.as_ref().and_then(|c| c.user_id.map(|u| u.to_string())),
                cert_expires_at: life.and_then(|l| {
                    OffsetDateTime::from_unix_timestamp(l.not_after)
                        .ok()?
                        .format(&Rfc3339)
                        .ok()
                }),
                cert_state: life.map(|l| CertState::at(l, now)),
                keystore: i.store.describe().into(),
                p2p_enabled: false,
            })
        })
        .await
    }

    /// Try the address with the chosen CA before `configure`, for at most 8 seconds. Changes nothing
    /// and is no condition for `configure`: show the suggestion and let the user go on.
    /// `Failed` codes: `SERVER_UNREACHABLE` (address or network), `SERVER_CA_MISMATCH` (the CA is not
    /// this server's), `SERVER_NAME_MISMATCH`, `SERVER_CERT_DATE`, `NOT_GUIDE_SERVER`.
    pub async fn probe_server(&self, edge_url: String, ca_pem: String) -> Result<(), CoreError> {
        self.run(|_| async move { crate::probe::probe(&edge_url, ca_pem.as_bytes()).await })
            .await
    }

    /// Step 1: institution address (`https://...`) and its CA certificate (PEM text).
    pub async fn configure(&self, edge_url: String, ca_pem: String) -> Result<ProfileStatus, CoreError> {
        self.run(|i| async move {
            guide_client::tls::load_ca(ca_pem.as_bytes())?;
            let ca = i.profile.dir.join(CA_FILE);
            guide_client::fsutil::write_atomic(&ca, ca_pem.as_bytes()).map_err(ClientError::from)?;
            Guide::init(&i.profile, edge_url.trim(), &ca)?;
            end(std::mem::replace(&mut *i.session.lock().await, Session::None));
            *i.offline.lock().await = None;
            Ok(())
        })
        .await?;
        self.status().await
    }

    /// The device CSR (PEM). The TLS key is generated once, in the secret store.
    pub async fn make_csr(&self) -> Result<String, CoreError> {
        self.run(|i| async move {
            let (p, s) = (i.profile.clone(), i.store.clone());
            let path = tokio::task::spawn_blocking(move || Guide::ensure_tls_csr(&p, &*s))
                .await
                .map_err(|e| CoreError::Invalid { message: e.to_string() })??;
            std::fs::read_to_string(path).map_err(|e| ClientError::from(e).into())
        })
        .await
    }

    /// Step 2 (ADR 0005): keys + TLS key + CSR on the device, enrollment with code/user/password.
    /// Then show `device_fingerprint` and call `poll_enrollment` until approved.
    /// `OTHER_USER`: messages of another user are on this phone (`wipe_local_messages`).
    pub async fn enroll(
        &self,
        code: String,
        username: String,
        password: String,
        device_name: String,
    ) -> Result<EnrollInfo, CoreError> {
        self.run(|i| async move {
            i.same_user(&username)?;
            let mut s = i.session.lock().await;
            let mut g = match std::mem::replace(&mut *s, Session::None) {
                Session::Owned(g) => g,
                live @ Session::Live(..) => {
                    *s = live;
                    return Err(CoreError::Invalid {
                        message: "zaten giriş yapılmış".into(),
                    });
                }
                Session::None => i.open().await?,
            };
            let r = g
                .enroll_csr(code.trim(), username.trim(), &password, device_name.trim())
                .await;
            let fp = g.device_fingerprint();
            *s = Session::Owned(g);
            let r = r?;
            Ok(EnrollInfo {
                device_id: r.device_id,
                status: r.status,
                device_fingerprint: guide_client::group_fingerprint(&fp?),
            })
        })
        .await
    }

    /// Enroll this phone again: its device was revoked, its certificate has expired or its keys are
    /// lost. Needs a new code and the administrator's approval, like `enroll`. Call it only after
    /// the user has confirmed: the old keys, certificate and session are deleted before the edge
    /// judges the code, so a device that still works is given up. The local history stays. An edge
    /// that cannot be reached (codes of `probe_server`) leaves everything as it was.
    pub async fn reenroll(
        &self,
        code: String,
        username: String,
        password: String,
        device_name: String,
    ) -> Result<EnrollInfo, CoreError> {
        self.run(|i| async move {
            let _auth = i.auth.lock().await;
            let c = i.profile.load_config()?;
            i.same_user(&username)?;
            let ca = std::fs::read(&c.ca_path).map_err(ClientError::from)?;
            crate::probe::probe(&c.edge_url, &ca).await?;
            let mut s = i.session.lock().await;
            i.signed_out.fetch_add(1, Ordering::SeqCst);
            i.stop_jobs();
            // Not the old one, even if it is ours: it may have opened the store as it was.
            end(std::mem::replace(&mut *s, Session::None));
            *i.offline.lock().await = None;
            let mut g = i.open_for_reenroll().await?;
            let r = g
                .reenroll(code.trim(), username.trim(), &password, device_name.trim())
                .await;
            let fp = g.device_fingerprint();
            *s = Session::Owned(g);
            let r = r?;
            Ok(EnrollInfo {
                device_id: r.device_id,
                status: r.status,
                device_fingerprint: guide_client::group_fingerprint(&fp?),
            })
        })
        .await
    }

    /// Give up an enrollment that waits for approval (wrong server, wrong user) and go back to
    /// `Enroll`. Only this phone forgets it: the administrator still sees the request and should
    /// reject it.
    pub async fn cancel_enrollment(&self) -> Result<ProfileStatus, CoreError> {
        self.run(|i| async move {
            let mut s = i.session.lock().await;
            if i.step() != SetupStep::Awaiting {
                return Err(CoreError::Invalid {
                    message: "onay bekleyen kayıt yok".into(),
                });
            }
            end(std::mem::replace(&mut *s, Session::None));
            i.store.delete(ITEM_POLL_SECRET)?;
            i.store.delete(ITEM_ENROLLMENT_ID)?;
            // As after a rejection: the next code enrolls the same device keys.
            let mut c = i.profile.load_config()?;
            c.device_id = None;
            c.device_fingerprint = None;
            Ok(i.profile.save_config(&c)?)
        })
        .await?;
        self.status().await
    }

    /// One poll of the pending enrollment. `Approved`: the certificate is installed.
    pub async fn poll_enrollment(&self) -> Result<EnrollmentPoll, CoreError> {
        self.run(|i| async move {
            let mut s = i.session.lock().await;
            let mut g = match std::mem::replace(&mut *s, Session::None) {
                Session::Owned(g) => g,
                live @ Session::Live(..) => {
                    *s = live;
                    return Ok(EnrollmentPoll::NotPending);
                }
                Session::None => i.open().await?,
            };
            let r = match g.enrollment_pending() {
                Ok(false) => Ok(EnrollmentPoll::NotPending),
                Ok(true) => g.poll_enrollment().await.map(|st| match st {
                    EnrollmentState::Pending => EnrollmentPoll::Pending,
                    EnrollmentState::Approved => EnrollmentPoll::Approved,
                    EnrollmentState::Rejected => EnrollmentPoll::Rejected,
                }),
                Err(e) => Err(e),
            };
            // A rebuilt TLS client after approval: reopen on the next call.
            *s = if r.as_ref().is_ok_and(|p| *p == EnrollmentPoll::Approved) {
                Session::None
            } else {
                Session::Owned(g)
            };
            Ok(r?)
        })
        .await
    }

    /// Sign in; starts the realtime pump and resumes unfinished transfers in the background.
    /// A session that is still open (its realtime pump may have ended: revoked, refresh refused)
    /// is closed first. Wrong credentials then leave the profile signed out, ready to try again.
    /// Also renews the device certificate when it is due. `CERT_EXPIRED`: only `reenroll` helps.
    pub async fn login(&self, username: String, password: String) -> Result<Me, CoreError> {
        self.run(|i| async move {
            let _auth = i.auth.lock().await;
            let mut s = i.session.lock().await;
            let mut g = match std::mem::replace(&mut *s, Session::None) {
                Session::Owned(g) => g,
                old => {
                    // No `logout` on the old one: it would delete the stored refresh token.
                    end(old);
                    i.open().await?
                }
            };
            match g.login(username.trim(), &password).await {
                Ok(me) => {
                    i.go_live(&mut s, g).await;
                    Ok(me.into())
                }
                Err(e) => {
                    *s = Session::Owned(g);
                    Err(e.into())
                }
            }
        })
        .await
    }

    /// App start or return to the foreground: continue the stored session (refresh token in the
    /// secret store) without a password, restarting the realtime pump if it has ended.
    /// `Ok(None)`: the session is gone, sign in again. After any error it is still there, and
    /// `chats` and `open_chat` show the local history. Try again later, except on `CERT_EXPIRED`.
    pub async fn restore_session(&self) -> Result<Option<Me>, CoreError> {
        self.run(|i| async move {
            let _auth = i.auth.lock().await;
            let signed_out = i.signed_out.load(Ordering::SeqCst);
            let live = match &*i.session.lock().await {
                Session::Live(g, tasks) => Some((g.clone(), tasks.first().is_some_and(|t| t.is_finished()))),
                _ => None,
            };
            if let Some((g, pump_ended)) = live {
                let r = g.api.me().await;
                let mut s = i.session.lock().await;
                if i.signed_out.load(Ordering::SeqCst) != signed_out {
                    return Ok(None);
                }
                return match r {
                    Ok(me) => {
                        if pump_ended {
                            let tasks = i.start_background(&g);
                            end(std::mem::replace(&mut *s, Session::Live(g, tasks)));
                        }
                        Ok(Some(me.into()))
                    }
                    Err(e) if e.ends_session() => {
                        end(std::mem::replace(&mut *s, Session::None));
                        Ok(None)
                    }
                    Err(e) => Err(e.into()),
                };
            }
            if i.step() != SetupStep::Login {
                return Ok(None);
            }
            let mut g = i.open().await?;
            let r = g.whoami().await;
            let mut s = i.session.lock().await;
            if i.signed_out.load(Ordering::SeqCst) != signed_out {
                drop(s);
                // The user signed out meanwhile; the token may have been renewed and stored since.
                let _ = tokio::time::timeout(LOGOUT_WAIT, g.logout()).await;
                i.store.delete(ITEM_REFRESH)?;
                return Ok(None);
            }
            match r {
                Ok(me) => {
                    i.go_live(&mut s, g).await;
                    Ok(Some(me.into()))
                }
                Err(e) if e.ends_session() => Ok(None),
                Err(e) => Err(e.into()),
            }
        })
        .await
    }

    /// Sign out. Takes a few seconds at most, also without a network or a session: from then on the
    /// stored session and the way to the local history are gone. The messages stay on the phone
    /// (`wipe_local_messages`).
    pub async fn logout(&self) -> Result<(), CoreError> {
        self.run(|i| async move {
            i.signed_out.fetch_add(1, Ordering::SeqCst);
            i.stop_jobs();
            let live = end(std::mem::replace(&mut *i.session.lock().await, Session::None));
            let g = match live {
                Some(g) => Some(g),
                None => i.reader().await.ok().map(|(g, _)| g),
            };
            *i.offline.lock().await = None;
            if let Some(g) = &g {
                let _ = tokio::time::timeout(LOGOUT_WAIT, g.logout()).await;
            }
            i.store.delete(ITEM_REFRESH)?;
            if g.is_some() {
                i.emit(CoreEvent::SessionEnded {
                    error: None,
                    code: None,
                });
            }
            Ok(())
        })
        .await
    }

    /// Erase the messages and transfer records of this phone, also after `logout`. Confirmed devices
    /// stay unless `forget_devices`. The edge keeps what it has, received files stay where they
    /// are, and running or unfinished transfers cannot be continued.
    pub async fn wipe_local_messages(&self, forget_devices: bool) -> Result<(), CoreError> {
        self.run(|i| async move {
            let mut s = i.session.lock().await;
            let mut offline = i.offline.lock().await;
            *offline = None;
            // The background tasks would write new records in between.
            i.stop_jobs();
            match std::mem::replace(&mut *s, Session::None) {
                Session::Live(g, tasks) => {
                    end(Session::Live(g.clone(), tasks));
                    let r = g.wipe_local_messages(forget_devices).await;
                    let tasks = i.start_background(&g);
                    *s = Session::Live(g, tasks);
                    Ok(r?)
                }
                Session::Owned(g) => {
                    let r = g.wipe_local_messages(forget_devices).await;
                    *s = Session::Owned(g);
                    Ok(r?)
                }
                Session::None => Ok(i.open().await?.wipe_local_messages(forget_devices).await?),
            }
        })
        .await
    }

    /// After `LOCAL_STORE`, when the user asks for it: keep the readable messages and put the
    /// damaged file aside. New messages can then arrive again.
    pub async fn recover_local_store(&self) -> Result<RecoveredStore, CoreError> {
        self.run(|i| async move {
            let (g, _) = i.reader().await?;
            let r = g.recover_local_store().await?;
            Ok(RecoveredStore {
                kept: r.kept as u64,
                skipped: r.skipped as u64,
                saved_as: r.saved_as.map(|p| p.display().to_string()),
            })
        })
        .await
    }

    /// Directory search (other devices; own device excluded) with local trust state.
    pub async fn directory(&self, query: Option<String>) -> Result<Vec<Contact>, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let me = g.config.device_id;
            let list = g.directory(query.as_deref().filter(|q| !q.trim().is_empty())).await?;
            Ok(list
                .into_iter()
                .filter(|e| Some(e.device_id) != me)
                .map(|e| {
                    let t = g.trust_status(&e).map(Trust::from).unwrap_or(Trust::New);
                    Contact::new(e, t)
                })
                .collect())
        })
        .await
    }

    /// Mark devices as confirmed after the user has compared their fingerprints, without sending
    /// anything. Fails, changing nothing, when a device is not listed with exactly that fingerprint.
    /// A `NewGroupMember` is approved by the next `send_message` or `share_file` instead.
    pub async fn confirm_devices(&self, approvals: Vec<Approval>) -> Result<(), CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let listed = g.directory(None).await?;
            let mut confirmed = vec![];
            for (device, fingerprint) in crate::model::approvals(&approvals)? {
                let e = listed
                    .iter()
                    .find(|e| e.device_id == device && e.fingerprint == fingerprint)
                    .ok_or_else(|| CoreError::Invalid {
                        message: "Cihaz bu parmak iziyle dizinde yok. Kişiyi yeniden açıp izi tekrar karşılaştırın."
                            .into(),
                    })?;
                confirmed.push(e);
            }
            let path = g.profile.trust_path();
            let mut store = TrustStore::load(&path)?;
            for e in confirmed {
                store.check(
                    &path,
                    e,
                    TrustDecision {
                        accept_new: true,
                        accept_changed: true,
                    },
                )?;
            }
            Ok(())
        })
        .await
    }

    /// The devices of a chat that wait for a confirmation. Empty: nothing to ask.
    pub async fn chat_trust(&self, conversation_id: String) -> Result<Vec<PendingDevice>, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let pending = g.conversation_trust(uuid(&conversation_id)?).await?;
            Ok(pending.into_iter().map(PendingDevice::from).collect())
        })
        .await
    }

    /// Both lists, with the receipts of delivered files checked.
    pub async fn transfers(&self) -> Result<TransferLists, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let (inbox, outbox) = (g.incoming().await?, g.outbox().await?);
            g.verify_receipts(&outbox).await;
            let st = g.local_state().unwrap_or_default();
            let receiving: Vec<_> = g.journal().map(|j| j.pending()).unwrap_or_default();
            Ok(TransferLists {
                inbox: inbox
                    .into_iter()
                    .map(|t| {
                        let id = t.view.transfer_id;
                        let open = receiving.iter().any(|e| e.transfer_id == id);
                        TransferInfo {
                            sender_trust: Some(t.sender_trust.into()),
                            ..TransferInfo::new(t.view, Direction::Incoming, st.transfers.get(&id), open)
                        }
                    })
                    .collect(),
                outbox: outbox
                    .into_iter()
                    .map(|v| {
                        let open = unfinished(&g, &v, Direction::Outgoing);
                        let meta = st.transfers.get(&v.transfer_id);
                        TransferInfo::new(v, Direction::Outgoing, meta, open)
                    })
                    .collect(),
            })
        })
        .await
    }

    /// Continue a transfer with `resumable` at once instead of waiting for the connection to come
    /// back. While it is already being transferred this waits for that.
    pub async fn resume_transfer(&self, transfer_id: String) -> Result<TransferInfo, CoreError> {
        self.run_transfer(|i| async move {
            let g = i.live().await?;
            let id = uuid(&transfer_id)?;
            let v = g.resume_transfer(id).await.map_err(|e| upload_error(&g, id, e))?;
            let direction = if Some(v.sender_device_id) == g.config.device_id {
                Direction::Outgoing
            } else {
                Direction::Incoming
            };
            Ok(describe(&g, v, direction))
        })
        .await
    }

    /// Send a file (readable path inside the app sandbox) to one device. A first-seen or changed
    /// fingerprint fails with `TrustRequired`; repeat with that fingerprint in `approved_fingerprint`.
    /// `UPLOAD_INTERRUPTED`: the upload goes on by itself, do not offer to send the file again.
    pub async fn send_file(
        &self,
        device_id: String,
        path: String,
        approved_fingerprint: Option<String>,
    ) -> Result<TransferInfo, CoreError> {
        self.run_transfer(|i| async move {
            let g = i.live().await?;
            let dev = uuid(&device_id)?;
            let entry = g
                .directory(None)
                .await?
                .into_iter()
                .find(|e| e.device_id == dev)
                .ok_or_else(|| CoreError::Invalid {
                    message: "alıcı cihaz dizinde yok".into(),
                })?;
            let ok = approved_fingerprint.as_deref() == Some(entry.fingerprint.as_str());
            let decision = TrustDecision {
                accept_new: ok,
                accept_changed: ok,
            };
            let h = match g.begin_send(&entry, decision, Path::new(&path), None).await {
                Err(ClientError::FingerprintUnconfirmed { .. }) | Err(ClientError::FingerprintChanged { .. }) => {
                    let store = TrustStore::load(&g.profile.trust_path())?;
                    let status = store.status(&entry);
                    return Err(CoreError::TrustRequired {
                        pending: vec![store.pending(entry, status).into()],
                    });
                }
                r => r?,
            };
            let id = h.transfer.transfer_id;
            let v = g.finish_send(h).await.map_err(|e| upload_error(&g, id, e))?;
            Ok(describe(&g, v, Direction::Outgoing))
        })
        .await
    }

    /// The sender of a waiting file, key compared, before anything is downloaded. None: confirmed.
    /// Otherwise show it; the user's approval goes to `accept_transfer`.
    pub async fn incoming_trust(&self, transfer_id: String) -> Result<Option<PendingDevice>, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            Ok(g.incoming_trust(uuid(&transfer_id)?).await?.map(PendingDevice::from))
        })
        .await
    }

    /// Accept an incoming transfer: download, verify, save under `dest_dir`, send the receipt.
    /// A sender whose confirmed fingerprint changed fails with `TrustRequired` before anything is
    /// downloaded; repeat with the approval. A first-seen sender does not stop it (`sender_trust` is
    /// then `New`): ask with `incoming_trust` first. An approval confirms the device for good.
    pub async fn accept_transfer(
        &self,
        transfer_id: String,
        dest_dir: String,
        approvals: Vec<Approval>,
    ) -> Result<ReceivedFile, CoreError> {
        self.run_transfer(|i| async move {
            let g = i.live().await?;
            let id = uuid(&transfer_id)?;
            let r = g
                .receive_approved(id, &PathBuf::from(dest_dir), &crate::model::approvals(&approvals)?)
                .await?;
            Ok(ReceivedFile {
                transfer_id: r.transfer_id.to_string(),
                path: r.path.display().to_string(),
                receipt_sent: r.receipt_sent,
                status: r.status.into(),
                sender_trust: r.sender_trust.map(Trust::from),
                warning: r.warning.map(str::to_owned),
            })
        })
        .await
    }

    pub async fn reject_transfer(&self, transfer_id: String) -> Result<TransferInfo, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let v = g.reject(uuid(&transfer_id)?).await?;
            Ok(describe(&g, v, Direction::Incoming))
        })
        .await
    }

    pub async fn cancel_transfer(&self, transfer_id: String) -> Result<TransferInfo, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let v = g.cancel(uuid(&transfer_id)?).await?;
            Ok(describe(&g, v, Direction::Outgoing))
        })
        .await
    }

    /// Conversations (messages synced first), newest first. When the edge does not answer, or there
    /// is no session yet, the ones on this phone with `stale`. Waiting for the edge can take half a
    /// minute: show `local_chats` first. `NotLoggedIn`: signed out or the session was ended.
    pub async fn chats(&self) -> Result<ChatList, CoreError> {
        self.run(|i| async move {
            let (g, live) = i.reader().await?;
            if !live {
                return Ok(chat_list(
                    &g,
                    local_chats(&*g.local_state()?, g.config.user_id),
                    true,
                    None,
                ));
            }
            let mut problem = g.sync_messages().await.err();
            // Asking again would only double the wait.
            let away = matches!(problem, Some(ClientError::Network(_) | ClientError::CertExpired));
            if !away && !problem.as_ref().is_some_and(ClientError::ends_session) {
                match g.conversations().await {
                    Ok(list) => {
                        let _ = forget_left(&g, &list);
                        let stale = problem.is_some();
                        return Ok(chat_list(
                            &g,
                            list.into_iter().map(Chat::from).collect(),
                            stale,
                            problem,
                        ));
                    }
                    Err(e) if e.ends_session() || problem.is_none() => problem = Some(e),
                    Err(_) => {}
                }
            }
            if problem.as_ref().is_some_and(ClientError::ends_session) {
                return Err(CoreError::NotLoggedIn);
            }
            Ok(chat_list(
                &g,
                local_chats(&*g.local_state()?, g.config.user_id),
                true,
                problem,
            ))
        })
        .await
    }

    /// `chats` from this phone only, without a network request. Always `stale`.
    pub async fn local_chats(&self) -> Result<ChatList, CoreError> {
        self.run(|i| async move {
            let (g, _) = i.reader().await?;
            Ok(chat_list(
                &g,
                local_chats(&*g.local_state()?, g.config.user_id),
                true,
                None,
            ))
        })
        .await
    }

    pub async fn create_direct_chat(&self, user_id: String) -> Result<Chat, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let v = g.create_direct(uuid(&user_id)?).await?;
            Ok(Chat::new(v, 0, None))
        })
        .await
    }

    pub async fn create_group_chat(&self, title: String, member_user_ids: Vec<String>) -> Result<Chat, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let members = member_user_ids.iter().map(|u| uuid(u)).collect::<Result<_, _>>()?;
            let v = g.create_group(title.trim(), members).await?;
            Ok(Chat::new(v, 0, None))
        })
        .await
    }

    pub async fn leave_chat(&self, conversation_id: String) -> Result<(), CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            Ok(g.leave_conversation(uuid(&conversation_id)?).await?)
        })
        .await
    }

    /// Sync one conversation, mark it read and return its verified local messages (oldest first).
    /// When the edge does not answer, or there is no session yet, the ones on this phone with
    /// `stale`. As with `chats`, show `local_messages` first.
    pub async fn open_chat(&self, conversation_id: String) -> Result<ChatMessages, CoreError> {
        self.run(|i| async move {
            let (g, live) = i.reader().await?;
            let conv = uuid(&conversation_id)?;
            let problem = match live {
                true => g.sync_conversation(conv).await.err(),
                false => None,
            };
            if problem.as_ref().is_some_and(ClientError::ends_session) {
                return Err(CoreError::NotLoggedIn);
            }
            g.mark_read(conv)?;
            Ok(ChatMessages {
                messages: messages(&g, conv)?,
                stale: !live || problem.is_some(),
                problem: problem.map(SyncProblem::from),
            })
        })
        .await
    }

    /// `open_chat` from this phone only: no network request, nothing is marked read. Always `stale`.
    /// Enough after `ReceiptsChanged`.
    pub async fn local_messages(&self, conversation_id: String) -> Result<ChatMessages, CoreError> {
        self.run(|i| async move {
            let (g, _) = i.reader().await?;
            Ok(ChatMessages {
                messages: messages(&g, uuid(&conversation_id)?)?,
                stale: true,
                problem: None,
            })
        })
        .await
    }

    /// The chat is on screen and the app is in the foreground: tell the edge it has been read.
    /// Sent once per new incoming message, never when policy or preference is off; failures are
    /// left for the next call. Returns whether a report went out.
    pub async fn mark_chat_read(&self, conversation_id: String) -> Result<bool, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let conv = uuid(&conversation_id)?;
            g.mark_read(conv)?;
            Ok(g.report_read(conv).await.unwrap_or(false))
        })
        .await
    }

    /// Own read-receipt preference and the organisation policy.
    pub async fn read_receipts(&self) -> Result<ReadReceipts, CoreError> {
        self.run(|i| async move { Ok(i.live().await?.read_receipts().await?.into()) })
            .await
    }

    pub async fn set_read_receipts(&self, enabled: bool) -> Result<ReadReceipts, CoreError> {
        self.run(|i| async move { Ok(i.live().await?.set_read_receipts(enabled).await?.into()) })
            .await
    }

    /// Text message. Unconfirmed member devices fail with `TrustRequired`; repeat with approvals.
    pub async fn send_message(
        &self,
        conversation_id: String,
        text: String,
        reply_to: Option<String>,
        approvals: Vec<Approval>,
    ) -> Result<Message, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let reply = reply_to.as_deref().map(uuid).transpose()?;
            let m = g
                .send_message(
                    uuid(&conversation_id)?,
                    &text,
                    reply,
                    vec![],
                    &crate::model::approvals(&approvals)?,
                )
                .await?;
            Ok(m.into())
        })
        .await
    }

    /// Share a file in a conversation (one transfer per recipient device + one message). Devices it did not
    /// reach are named in `missed_note`; their transfers are cancelled.
    pub async fn share_file(
        &self,
        conversation_id: String,
        path: String,
        text: String,
        approvals: Vec<Approval>,
    ) -> Result<SharedFile, CoreError> {
        self.run_transfer(|i| async move {
            let g = i.live().await?;
            let r = g
                .share_file_in_conversation(
                    uuid(&conversation_id)?,
                    Path::new(&path),
                    &text,
                    &crate::model::approvals(&approvals)?,
                )
                .await?;
            Ok(SharedFile {
                message: r.message.into(),
                missed_note: guide_client::missed_note(&r.missed),
            })
        })
        .await
    }
}
