//! `GuideCore`: the mobile counterpart of `guide-desktop`'s worker. One object per profile; it
//! owns a small tokio runtime, so Swift/Kotlin can await its methods from any executor.

// `guide_client::ClientError` is large by design (typed edge errors); the closure only forwards
// it to `spawn_blocking`, once per user action (same as guide-desktop's worker).
#![allow(clippy::result_large_err)]

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use guide_client::{Guide, KeyStore, Profile, Progress, TrustDecision};
use guide_contracts::EnrollmentState;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::model::*;
use crate::store::{PlatformKeyStore, SecretStore};

/// File name of the institution CA inside the profile (public data).
const CA_FILE: &str = "edge-ca.pem";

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
            })))
    }

    async fn live(&self) -> Result<Arc<Guide>, CoreError> {
        match &*self.session.lock().await {
            Session::Live(g, _) => Ok(g.clone()),
            _ => Err(CoreError::NotLoggedIn),
        }
    }

    /// Realtime pump plus the resume of unfinished receipts/uploads from an earlier run.
    fn start_background(self: &Arc<Self>, g: &Arc<Guide>) -> Vec<JoinHandle<()>> {
        let (w, me) = (g.clone(), self.clone());
        let watch = tokio::spawn(async move {
            let r = w.watch(None).await;
            me.emit(CoreEvent::SessionEnded {
                error: r.err().map(|e| e.to_string()),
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

    async fn go_live(self: &Arc<Self>, g: Guide) -> Arc<Guide> {
        let g = Arc::new(g);
        let tasks = self.start_background(&g);
        let old = std::mem::replace(&mut *self.session.lock().await, Session::Live(g.clone(), tasks));
        end(old);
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

/// The stored session is gone (expired/revoked refresh token, device no longer approved).
fn is_auth_failure(e: &guide_client::ClientError) -> bool {
    matches!(e, guide_client::ClientError::NotLoggedIn) || matches!(e.status(), Some(401 | 403))
}

impl GuideCore {
    /// Run `f` on the core's runtime; the returned future is executor-agnostic.
    async fn run<T, F, Fut>(&self, f: F) -> Result<T, CoreError>
    where
        T: Send + 'static,
        F: FnOnce(Arc<Inner>) -> Fut,
        Fut: Future<Output = Result<T, CoreError>> + Send + 'static,
    {
        let rt = self.rt.as_ref().expect("runtime lives until drop");
        rt.spawn(f(self.inner.clone())).await.map_err(|e| CoreError::Failed {
            code: "INTERNAL".into(),
            message: format!("çekirdek görevi yarıda kaldı: {e}"),
            suggestion: "Uygulamayı yeniden açın.".into(),
        })?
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
        });
        inner.fix_ca_path()?;
        Ok(Arc::new(Self { rt: Some(rt), inner }))
    }

    /// Wizard step and public profile data, from files only (the secret store is not touched).
    pub async fn status(&self) -> Result<ProfileStatus, CoreError> {
        self.run(|i| async move {
            let c = i.profile.load_config().ok();
            let logged_in = matches!(&*i.session.lock().await, Session::Live(..));
            Ok(ProfileStatus {
                step: i.step(),
                edge_url: c.as_ref().map(|c| c.edge_url.clone()),
                username: c.as_ref().and_then(|c| c.username.clone()),
                device_id: c.as_ref().and_then(|c| c.device_id.map(|d| d.to_string())),
                device_fingerprint: c
                    .as_ref()
                    .and_then(|c| c.device_fingerprint.as_deref().map(guide_client::group_fingerprint)),
                logged_in,
                keystore: i.store.describe().into(),
                p2p_enabled: false,
            })
        })
        .await
    }

    /// Step 1: institution address (`https://...`) and its CA certificate (PEM text).
    pub async fn configure(&self, edge_url: String, ca_pem: String) -> Result<ProfileStatus, CoreError> {
        self.run(|i| async move {
            guide_client::tls::load_ca(ca_pem.as_bytes())?;
            let ca = i.profile.dir.join(CA_FILE);
            guide_client::fsutil::write_atomic(&ca, ca_pem.as_bytes()).map_err(guide_client::ClientError::from)?;
            Guide::init(&i.profile, edge_url.trim(), &ca)?;
            end(std::mem::replace(&mut *i.session.lock().await, Session::None));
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
            std::fs::read_to_string(path).map_err(|e| guide_client::ClientError::from(e).into())
        })
        .await
    }

    /// Step 2 (ADR 0005): keys + TLS key + CSR on the device, enrollment with code/user/password.
    /// Then show `device_fingerprint` and call `poll_enrollment` until approved.
    pub async fn enroll(
        &self,
        code: String,
        username: String,
        password: String,
        device_name: String,
    ) -> Result<EnrollInfo, CoreError> {
        self.run(|i| async move {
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
                    drop(s);
                    i.go_live(g).await;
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
    /// `Ok(None)`: the session is gone, sign in again. Network errors are returned as errors.
    pub async fn restore_session(&self) -> Result<Option<Me>, CoreError> {
        self.run(|i| async move {
            let _auth = i.auth.lock().await;
            let live = match &*i.session.lock().await {
                Session::Live(g, tasks) => Some((g.clone(), tasks.first().is_some_and(|t| t.is_finished()))),
                _ => None,
            };
            if let Some((g, pump_ended)) = live {
                return match g.api.me().await {
                    Ok(me) => {
                        if pump_ended {
                            let tasks = i.start_background(&g);
                            let old = std::mem::replace(&mut *i.session.lock().await, Session::Live(g, tasks));
                            end(old);
                        }
                        Ok(Some(me.into()))
                    }
                    Err(e) if is_auth_failure(&e) => {
                        end(std::mem::replace(&mut *i.session.lock().await, Session::None));
                        Ok(None)
                    }
                    Err(e) => Err(e.into()),
                };
            }
            if i.step() != SetupStep::Login {
                return Ok(None);
            }
            let mut g = i.open().await?;
            match g.whoami().await {
                Ok(me) => {
                    i.go_live(g).await;
                    Ok(Some(me.into()))
                }
                Err(e) if is_auth_failure(&e) => Ok(None),
                Err(e) => Err(e.into()),
            }
        })
        .await
    }

    pub async fn logout(&self) -> Result<(), CoreError> {
        self.run(|i| async move {
            let old = std::mem::replace(&mut *i.session.lock().await, Session::None);
            if let Some(g) = end(old) {
                let _ = g.logout().await;
                i.emit(CoreEvent::SessionEnded { error: None });
            }
            Ok(())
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

    pub async fn transfers(&self) -> Result<TransferLists, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let (inbox, outbox) = (g.inbox().await?, g.outbox().await?);
            let meta = g.local_state().map(|s| s.transfers.clone()).unwrap_or_default();
            let map = |v: Vec<_>, d| {
                v.into_iter()
                    .map(|t: guide_contracts::TransferView| {
                        let m = meta.get(&t.transfer_id);
                        TransferInfo::new(t, d, m)
                    })
                    .collect()
            };
            Ok(TransferLists {
                inbox: map(inbox, Direction::Incoming),
                outbox: map(outbox, Direction::Outgoing),
            })
        })
        .await
    }

    /// Send a file (readable path inside the app sandbox) to one device. A first-seen or changed
    /// fingerprint fails with `TrustRequired`; repeat with that fingerprint in `approved_fingerprint`.
    pub async fn send_file(
        &self,
        device_id: String,
        path: String,
        approved_fingerprint: Option<String>,
    ) -> Result<TransferInfo, CoreError> {
        self.run(|i| async move {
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
                Err(guide_client::ClientError::FingerprintUnconfirmed { .. })
                | Err(guide_client::ClientError::FingerprintChanged { .. }) => {
                    let stored = match g.trust_status(&entry)? {
                        guide_client::TrustStatus::Changed => {
                            guide_client::profile::TrustStore::load(&g.profile.trust_path())?
                                .devices
                                .get(&dev)
                                .map(|t| t.fingerprint.clone())
                        }
                        _ => None,
                    };
                    let t = g.trust_status(&entry)?.into();
                    return Err(CoreError::TrustRequired {
                        pending: vec![PendingDevice {
                            contact: Contact::new(entry, t),
                            stored_fingerprint: stored,
                        }],
                    });
                }
                r => r?,
            };
            let v = g.finish_send(h).await?;
            let meta = g
                .local_state()
                .ok()
                .and_then(|s| s.transfers.get(&v.transfer_id).cloned());
            Ok(TransferInfo::new(v, Direction::Outgoing, meta.as_ref()))
        })
        .await
    }

    /// Accept an incoming transfer: download, verify, save under `dest_dir`, send the receipt.
    /// A sender whose confirmed fingerprint changed fails with `TrustRequired` before anything is
    /// downloaded; repeat with the approval.
    pub async fn accept_transfer(
        &self,
        transfer_id: String,
        dest_dir: String,
        approvals: Vec<Approval>,
    ) -> Result<ReceivedFile, CoreError> {
        self.run(|i| async move {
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
            })
        })
        .await
    }

    pub async fn reject_transfer(&self, transfer_id: String) -> Result<TransferInfo, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let v = g.reject(uuid(&transfer_id)?).await?;
            Ok(TransferInfo::new(v, Direction::Incoming, None))
        })
        .await
    }

    pub async fn cancel_transfer(&self, transfer_id: String) -> Result<TransferInfo, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let v = g.cancel(uuid(&transfer_id)?).await?;
            Ok(TransferInfo::new(v, Direction::Outgoing, None))
        })
        .await
    }

    /// Conversations (messages synced first), newest first.
    pub async fn chats(&self) -> Result<Vec<Chat>, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let _ = g.sync_messages().await;
            Ok(g.conversations().await?.into_iter().map(Chat::from).collect())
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
    pub async fn open_chat(&self, conversation_id: String) -> Result<Vec<Message>, CoreError> {
        self.run(|i| async move {
            let g = i.live().await?;
            let conv = uuid(&conversation_id)?;
            g.sync_conversation(conv).await?;
            g.mark_read(conv)?;
            Ok(g.conversation_messages(conv)?.into_iter().map(Message::from).collect())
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
        self.run(|i| async move {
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
