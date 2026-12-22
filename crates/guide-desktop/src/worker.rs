//! Tokio runtime on its own thread. Owns `Guide`, the key store and all network/file work;
//! the UI only sends `Cmd` and reads `Evt`.

// `guide_client::ClientError` is large by design (typed edge errors); the closures here only
// forward it to `spawn_blocking`, once per user action.
#![allow(clippy::result_large_err)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Sender;

use guide_client::journal::JournalEntry;
use guide_client::localstore::{LocalStore, StoredMessage, TransferMeta};
use guide_client::profile::TrustStatus;
use guide_client::{ChatSummary, ClientError, Guide, KeyStore, PendingTrust, Profile, Progress, TrustDecision};
use guide_contracts::{ConversationView, DirectoryEntry, EnrollmentState, MeView, ReadReceiptsSetting, TransferView};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::logic::UiError;

/// Wizard step, derived from files on disk (never from the key store, to avoid prompts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// 1. Institution address + CA.
    Institution,
    /// 2. Enrollment code / user / password (ADR 0005 CSR flow; manual CSR under "Gelişmiş").
    Enroll,
    /// 3. CSR enrollment sent; waiting for the administrator (polling).
    Awaiting,
    /// 5. Sign in (4. "certificate installed" is shown by the UI right after approval).
    Login,
}

pub enum Cmd {
    Init {
        edge: String,
        ca: PathBuf,
    },
    MakeCsr,
    ImportCert(PathBuf),
    Enroll {
        code: String,
        user: String,
        pass: Zeroizing<String>,
        device: String,
    },
    /// ADR 0005: TLS key + CSR on the device, enroll with the CSR, then poll.
    EnrollCsr {
        code: String,
        user: String,
        pass: Zeroizing<String>,
        device: String,
    },
    /// One poll of the pending CSR enrollment.
    Poll,
    Login {
        user: String,
        pass: Zeroizing<String>,
    },
    Refresh,
    Directory,
    Send {
        entry: DirectoryEntry,
        decision: TrustDecision,
        path: PathBuf,
    },
    Resume(Uuid),
    Cancel(Uuid),
    Receive {
        id: Uuid,
        dir: PathBuf,
        /// Sender fingerprints confirmed in the trust prompt.
        approvals: Vec<(Uuid, String)>,
    },
    Reject(Uuid),
    ResumeReceipts,
    Health,
    Logout,
    /// Read the local encrypted message store without a session ("bağlantı yok").
    Offline,
    Chats,
    OpenChat(Uuid),
    NewDirect(Uuid),
    NewGroup {
        title: String,
        members: Vec<Uuid>,
    },
    UpdateMembers {
        conv: Uuid,
        add: Vec<Uuid>,
        remove: Vec<Uuid>,
    },
    Leave(Uuid),
    /// Text message, or a file shared to every recipient device when `file` is set.
    Post(Outgoing),
    /// The open chat is on screen in a focused window: report it read (best effort).
    MarkRead(Uuid),
    SetReadReceipts(bool),
    /// Re-read policy and preference (after `policy.changed`).
    ReadReceipts,
}

/// A message the user asked to send; re-sent unchanged (plus approvals) after a fingerprint prompt.
#[derive(Clone)]
pub struct Outgoing {
    pub conv: Uuid,
    pub text: String,
    pub reply_to: Option<Uuid>,
    pub file: Option<PathBuf>,
    pub approvals: Vec<(Uuid, String)>,
}

pub struct Info {
    pub profile: String,
    pub profile_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub tmp_bytes: u64,
    pub edge: String,
    pub keystore: &'static str,
    pub device_id: Option<Uuid>,
    pub fingerprint: Option<String>,
}

pub enum Evt {
    KeyStoreMissing(String),
    /// Another process works with this profile; retried until it ends (`Step` follows).
    ProfileInUse(UiError),
    Step {
        step: Step,
        csr: Option<PathBuf>,
        username: Option<String>,
        /// Public device fingerprint from config.json (no key store access).
        fingerprint: Option<String>,
    },
    CsrReady(PathBuf),
    CertImported(String),
    Enrolled {
        fingerprint: Option<String>,
    },
    /// CSR enrollment still pending (fingerprint for reading aloud).
    Pending {
        fingerprint: Option<String>,
    },
    /// Approved: certificate (leaf + issuing CA) installed in the profile.
    Approved {
        cert_fingerprint: Option<String>,
    },
    Rejected,
    /// No pending CSR enrollment in this profile (manual flow): fall back to "Durumu yenile".
    PollUnavailable,
    LoggedIn(MeView, Info),
    LoggedOut,
    Directory(Vec<(DirectoryEntry, TrustStatus)>),
    Lists {
        inbox: Vec<TransferView>,
        outbox: Vec<TransferView>,
        journal: Vec<JournalEntry>,
    },
    SendDone {
        path: PathBuf,
        result: Result<TransferView, UiError>,
    },
    Updated(TransferView),
    Received {
        id: Uuid,
        path: PathBuf,
        status: &'static str,
    },
    ReceiveFailed {
        id: Uuid,
        err: UiError,
    },
    /// The sender's key is not the confirmed one: nothing was saved, the user decides.
    SenderChanged {
        id: Uuid,
        dir: PathBuf,
        pending: PendingTrust,
        err: UiError,
    },
    Health(Result<String, UiError>),
    Progress(Progress),
    WatchEnded(Option<UiError>),
    Error(UiError),
    /// Local-only transfer metadata (file names, peer names) from the encrypted store.
    TransferMeta(Vec<TransferMeta>),
    Offline {
        chats: Vec<ChatSummary>,
        reason: String,
    },
    Chats(Vec<ChatSummary>),
    Chat {
        view: ConversationView,
        messages: Vec<StoredMessage>,
    },
    /// Opening a chat offline: local copy only.
    ChatLocal {
        conv: Uuid,
        messages: Vec<StoredMessage>,
    },
    ChatCreated(ConversationView),
    TrustNeeded {
        msg: Outgoing,
        pending: Vec<PendingTrust>,
    },
    Posted {
        conv: Uuid,
        /// Devices a shared file did not reach.
        missed: Option<String>,
    },
    PostFailed {
        err: UiError,
    },
    Left(Uuid),
    ReadReceipts(ReadReceiptsSetting),
}

pub struct Worker {
    pub tx: UnboundedSender<Cmd>,
}

impl Worker {
    pub fn spawn(profile_name: String, out: Sender<Evt>, repaint: Arc<dyn Fn() + Send + Sync>) -> Self {
        let (tx, rx) = unbounded_channel();
        std::thread::Builder::new()
            .name("guide-worker".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("tokio");
                rt.block_on(run(profile_name, rx, out, repaint));
            })
            .expect("worker thread");
        Self { tx }
    }
    /// Test harness only (feature `test-harness`, never enabled by the release build): run the
    /// same worker on an explicit profile directory with an injected key store (A8 `D01`).
    #[cfg(feature = "test-harness")]
    pub fn spawn_with_store(
        profile: Profile,
        store: Arc<dyn KeyStore>,
        out: Sender<Evt>,
        repaint: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        let (tx, rx) = unbounded_channel();
        std::thread::Builder::new()
            .name("guide-worker-test".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("tokio");
                rt.block_on(run_with(profile, store, rx, Out { tx: out, repaint }));
            })
            .expect("worker thread");
        Self { tx }
    }
    pub fn send(&self, c: Cmd) {
        let _ = self.tx.send(c);
    }
}

#[derive(Clone)]
struct Out {
    tx: Sender<Evt>,
    repaint: Arc<dyn Fn() + Send + Sync>,
}
impl Out {
    fn emit(&self, e: Evt) {
        let _ = self.tx.send(e);
        (self.repaint)();
    }
    fn err(&self, e: &guide_client::ClientError) {
        self.emit(Evt::Error(e.into()));
    }
}

/// The wizard step from the profile files only (the key store is not touched here).
pub fn derive_step(p: &Profile) -> Step {
    match p.load_config() {
        Err(_) => Step::Institution,
        Ok(c) => match (p.cert_path().exists(), c.device_id.is_some()) {
            (false, true) => Step::Awaiting,
            (_, false) => Step::Enroll,
            (true, true) => Step::Login,
        },
    }
}

fn dir_size(d: &std::path::Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(d) else { return 0 };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

// One long-lived value per worker; boxing the large variant would only add an indirection.
#[allow(clippy::large_enum_variant)]
enum Session {
    None,
    Owned(Guide),
    Live(Arc<Guide>),
}

async fn run(name: String, rx: UnboundedReceiver<Cmd>, tx: Sender<Evt>, repaint: Arc<dyn Fn() + Send + Sync>) {
    let out = Out { tx, repaint };
    let profile = match Profile::open(&name) {
        Ok(p) => p,
        Err(e) => return out.err(&e),
    };
    let mut told = false;
    let _lock = loop {
        match profile.lock() {
            Ok(l) => break l,
            Err(e @ ClientError::ProfileInUse) => {
                if !std::mem::replace(&mut told, true) {
                    out.emit(Evt::ProfileInUse((&e).into()));
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            Err(e) => return out.err(&e),
        }
    };
    // Only the OS-protected store; no plaintext fallback.
    let store: Arc<dyn KeyStore> = match guide_client::os_keystore(&name) {
        Ok(s) => Arc::from(s),
        Err(e) => return out.emit(Evt::KeyStoreMissing(format!("{e}\n\n{}", e.suggestion()))),
    };
    run_with(profile, store, rx, out).await
}

async fn run_with(profile: Profile, store: Arc<dyn KeyStore>, mut rx: UnboundedReceiver<Cmd>, out: Out) {
    let mut session = Session::None;
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();

    let step_evt = |p: &Profile| {
        let step = derive_step(p);
        let csr = p.csr_path().exists().then(|| p.csr_path());
        Evt::Step {
            step,
            csr,
            username: p.load_config().ok().and_then(|c| c.username),
            fingerprint: p.load_config().ok().and_then(|c| c.device_fingerprint),
        }
    };
    out.emit(step_evt(&profile));
    let mut offline: Option<LocalStore> = None;

    let open = |out: Out, profile: Profile, store: Arc<dyn KeyStore>| async move {
        let o = out.clone();
        Guide::open(profile, store).await.map(|g| {
            let g = g.with_progress(Arc::new(move |p: &Progress| o.emit(Evt::Progress(p.clone()))));
            match guide_client::p2p::P2pConfig::from_env() {
                Some(c) => g.with_p2p(c),
                None => g,
            }
        })
    };

    while let Some(cmd) = rx.recv().await {
        match cmd {
            Cmd::Init { edge, ca } => match Guide::init(&profile, edge.trim(), &ca) {
                Ok(_) => out.emit(step_evt(&profile)),
                Err(e) => out.err(&e),
            },
            Cmd::MakeCsr => {
                let (p, s) = (profile.clone(), store.clone());
                match tokio::task::spawn_blocking(move || Guide::ensure_tls_csr(&p, &*s)).await {
                    Ok(Ok(path)) => out.emit(Evt::CsrReady(path)),
                    Ok(Err(e)) => out.err(&e),
                    Err(e) => out.emit(Evt::Error(UiError::msg(e.to_string()))),
                }
            }
            Cmd::ImportCert(path) => {
                let (p, s) = (profile.clone(), store.clone());
                match tokio::task::spawn_blocking(move || Guide::import_cert(&p, &*s, &path)).await {
                    Ok(Ok(fp)) => {
                        out.emit(Evt::CertImported(fp));
                        out.emit(step_evt(&profile));
                    }
                    Ok(Err(e)) => out.err(&e),
                    Err(e) => out.emit(Evt::Error(UiError::msg(e.to_string()))),
                }
            }
            Cmd::Enroll {
                code,
                user,
                pass,
                device,
            } => {
                let mut g = match session {
                    Session::Owned(g) => g,
                    _ => match open(out.clone(), profile.clone(), store.clone()).await {
                        Ok(g) => g,
                        Err(e) => {
                            out.err(&e);
                            continue;
                        }
                    },
                };
                match g.enroll(code.trim(), user.trim(), &pass, device.trim()).await {
                    Ok(_) => out.emit(Evt::Enrolled {
                        fingerprint: g.device_fingerprint().ok(),
                    }),
                    Err(e) => out.err(&e),
                }
                session = Session::Owned(g);
            }
            Cmd::EnrollCsr {
                code,
                user,
                pass,
                device,
            } => {
                let mut g = match session {
                    Session::Owned(g) => g,
                    _ => match open(out.clone(), profile.clone(), store.clone()).await {
                        Ok(g) => g,
                        Err(e) => {
                            out.err(&e);
                            continue;
                        }
                    },
                };
                match g.enroll_csr(code.trim(), user.trim(), &pass, device.trim()).await {
                    Ok(_) => {
                        out.emit(Evt::Enrolled {
                            fingerprint: g.device_fingerprint().ok(),
                        });
                        out.emit(step_evt(&profile));
                    }
                    Err(e) => out.err(&e),
                }
                session = Session::Owned(g);
            }
            Cmd::Poll => {
                let mut g = match session {
                    Session::Owned(g) => g,
                    Session::Live(g) => {
                        session = Session::Live(g);
                        continue;
                    }
                    Session::None => match open(out.clone(), profile.clone(), store.clone()).await {
                        Ok(g) => g,
                        Err(e) => {
                            out.err(&e);
                            continue;
                        }
                    },
                };
                if !g.enrollment_pending().unwrap_or(false) {
                    out.emit(Evt::PollUnavailable);
                    session = Session::Owned(g);
                    continue;
                }
                match g.poll_enrollment().await {
                    Ok(EnrollmentState::Pending) => out.emit(Evt::Pending {
                        fingerprint: g.device_fingerprint().ok(),
                    }),
                    Ok(EnrollmentState::Approved) => {
                        let fp = std::fs::read(g.profile.cert_path())
                            .ok()
                            .and_then(|c| guide_client::tls::cert_fingerprint(&c).ok());
                        out.emit(Evt::Approved { cert_fingerprint: fp });
                        out.emit(step_evt(&profile));
                    }
                    Ok(EnrollmentState::Rejected) => out.emit(Evt::Rejected),
                    Err(e) => out.err(&e),
                }
                session = Session::Owned(g);
            }
            Cmd::Login { user, pass } => {
                let mut g = match session {
                    Session::Owned(g) => g,
                    Session::Live(g) => {
                        session = Session::Live(g);
                        continue;
                    }
                    Session::None => match open(out.clone(), profile.clone(), store.clone()).await {
                        Ok(g) => g,
                        Err(e) => {
                            out.err(&e);
                            continue;
                        }
                    },
                };
                match g.login(user.trim(), &pass).await {
                    Ok(me) => {
                        let g = Arc::new(g);
                        let info = Info {
                            profile: g.profile.name.clone(),
                            profile_dir: g.profile.dir.clone(),
                            tmp_dir: g.profile.tmp_dir(),
                            tmp_bytes: dir_size(&g.profile.tmp_dir()),
                            edge: g.config.edge_url.clone(),
                            keystore: g.keystore_name(),
                            device_id: g.config.device_id,
                            fingerprint: g.device_fingerprint().ok(),
                        };
                        out.emit(Evt::LoggedIn(me, info));
                        let (w, o) = (g.clone(), out.clone());
                        tasks.push(tokio::spawn(async move {
                            let r = w.watch(None).await;
                            o.emit(Evt::WatchEnded(r.err().map(|e| (&e).into())));
                        }));
                        // Unfinished receipts/uploads from an earlier run.
                        let (w, o) = (g.clone(), out.clone());
                        tasks.push(tokio::spawn(async move {
                            for (_, r) in w.resume().await {
                                if let Err(e) = r {
                                    o.err(&e);
                                }
                            }
                            refresh(&w, &o).await;
                        }));
                        session = Session::Live(g);
                    }
                    Err(e) => {
                        out.err(&e);
                        session = Session::Owned(g);
                    }
                }
            }
            Cmd::Offline => match LocalStore::open(profile.local_store_path(), &*store)
                .and_then(|l| l.load().map(|st| (l, st)))
            {
                Ok((l, st)) => {
                    let mut chats: Vec<ChatSummary> = st
                        .conversations
                        .values()
                        .map(|v| ChatSummary {
                            view: v.clone(),
                            unread: st.unread(v.conversation_id),
                            last_text: st.conversation(v.conversation_id).last().map(|m| m.text.clone()),
                        })
                        .collect();
                    chats.sort_by(|a, b| b.view.last_message_at.cmp(&a.view.last_message_at));
                    offline = Some(l);
                    out.emit(Evt::Offline {
                        chats,
                        reason: "Edge'e bağlı değilsiniz; yalnız bu cihazdaki şifreli yerel kopya gösteriliyor.".into(),
                    });
                }
                Err(e) => out.err(&e),
            },
            Cmd::OpenChat(conv) if !matches!(session, Session::Live(_)) => match offline.as_ref().map(|l| l.load()) {
                Some(Ok(st)) => out.emit(Evt::ChatLocal {
                    conv,
                    messages: st.conversation(conv).into_iter().cloned().collect(),
                }),
                Some(Err(e)) => out.err(&e),
                None => out.emit(Evt::Error(UiError::msg("Önce giriş yapın."))),
            },
            Cmd::Logout => {
                for t in tasks.drain(..) {
                    t.abort();
                }
                if let Session::Live(g) = &session {
                    let _ = g.logout().await;
                }
                session = Session::None;
                out.emit(Evt::LoggedOut);
                out.emit(step_evt(&profile));
            }
            cmd => {
                let Session::Live(g) = &session else {
                    out.emit(Evt::Error(UiError::msg("Önce giriş yapın.")));
                    continue;
                };
                tasks.retain(|t| !t.is_finished());
                let (g, o) = (g.clone(), out.clone());
                tasks.push(tokio::spawn(async move { live(cmd, g, o).await }));
            }
        }
    }
}

async fn refresh(g: &Guide, o: &Out) {
    let inbox = g.inbox().await;
    let outbox = g.outbox().await;
    match (inbox, outbox) {
        (Ok(inbox), Ok(outbox)) => {
            let journal = g
                .journal()
                .map(|j| j.entries.into_values().collect())
                .unwrap_or_default();
            o.emit(Evt::Lists { inbox, outbox, journal });
            if let Ok(st) = g.local_state() {
                o.emit(Evt::TransferMeta(st.transfers.into_values().collect()));
            }
        }
        (Err(e), _) | (_, Err(e)) => o.err(&e),
    }
}

async fn live(cmd: Cmd, g: Arc<Guide>, o: Out) {
    match cmd {
        Cmd::Refresh => refresh(&g, &o).await,
        Cmd::Directory => match g.directory(None).await {
            Ok(list) => {
                let me = g.config.device_id;
                let v = list
                    .into_iter()
                    .filter(|e| Some(e.device_id) != me)
                    .map(|e| {
                        let t = g.trust_status(&e).unwrap_or(TrustStatus::New);
                        (e, t)
                    })
                    .collect();
                o.emit(Evt::Directory(v));
            }
            Err(e) => o.err(&e),
        },
        Cmd::Send { entry, decision, path } => {
            // Two phases: the transfer id reaches the UI (Progress::SendStarted) before sealing.
            let r = match g.begin_send(&entry, decision, &path, None).await {
                Ok(h) => g.finish_send(h).await,
                Err(e) => Err(e),
            };
            o.emit(Evt::SendDone {
                path,
                result: r.map_err(|e| (&e).into()),
            });
            refresh(&g, &o).await;
        }
        Cmd::Resume(id) => match g.drive_upload(id).await {
            Ok(v) => o.emit(Evt::Updated(v)),
            Err(e) => o.err(&e),
        },
        Cmd::Cancel(id) => match g.cancel(id).await {
            Ok(v) => o.emit(Evt::Updated(v)),
            Err(e) => o.err(&e),
        },
        Cmd::Reject(id) => match g.reject(id).await {
            Ok(v) => o.emit(Evt::Updated(v)),
            Err(e) => o.err(&e),
        },
        Cmd::Receive { id, dir, approvals } => {
            match g.receive_approved(id, &dir, &approvals).await {
                Ok(r) => o.emit(Evt::Received {
                    id,
                    path: r.path,
                    status: r.status,
                }),
                Err(e) => {
                    let err = (&e).into();
                    o.emit(match e {
                        ClientError::SenderKeyChanged(p) => Evt::SenderChanged {
                            id,
                            dir,
                            pending: *p,
                            err,
                        },
                        _ => Evt::ReceiveFailed { id, err },
                    });
                }
            }
            refresh(&g, &o).await;
        }
        Cmd::ResumeReceipts => {
            for (_, r) in g.resume().await {
                if let Err(e) = r {
                    o.err(&e);
                }
            }
            refresh(&g, &o).await;
        }
        Cmd::Health => {
            let live = g.api.health_live().await;
            let ready = g.api.health_ready().await;
            o.emit(Evt::Health(match (live, ready) {
                (Ok(_), Ok(_)) => Ok("Edge çalışıyor ve hazır".into()),
                (Ok(_), Err(_)) => Ok("Edge çalışıyor, henüz hazır değil".into()),
                (Err(e), _) => Err((&e).into()),
            }));
        }
        Cmd::Chats => chats(&g, &o).await,
        Cmd::MarkRead(conv) => {
            let _ = g.mark_read(conv);
            let _ = g.report_read(conv).await;
        }
        Cmd::ReadReceipts => {
            if let Ok(s) = g.read_receipts().await {
                o.emit(Evt::ReadReceipts(s));
            }
        }
        Cmd::SetReadReceipts(on) => match g.set_read_receipts(on).await {
            Ok(s) => o.emit(Evt::ReadReceipts(s)),
            Err(e) => o.err(&e),
        },
        Cmd::OpenChat(conv) => open_chat(&g, &o, conv).await,
        Cmd::NewDirect(user) => match g.create_direct(user).await {
            Ok(v) => {
                o.emit(Evt::ChatCreated(v.clone()));
                chats(&g, &o).await;
                open_chat(&g, &o, v.conversation_id).await;
            }
            Err(e) => o.err(&e),
        },
        Cmd::NewGroup { title, members } => match g.create_group(&title, members).await {
            Ok(v) => {
                o.emit(Evt::ChatCreated(v.clone()));
                chats(&g, &o).await;
                open_chat(&g, &o, v.conversation_id).await;
            }
            Err(e) => o.err(&e),
        },
        Cmd::UpdateMembers { conv, add, remove } => match g.update_members(conv, add, remove, None).await {
            Ok(_) => open_chat(&g, &o, conv).await,
            Err(e) => o.err(&e),
        },
        Cmd::Leave(conv) => match g.leave_conversation(conv).await {
            Ok(()) => {
                o.emit(Evt::Left(conv));
                chats(&g, &o).await;
            }
            Err(e) => o.err(&e),
        },
        Cmd::Post(msg) => {
            let r = match &msg.file {
                Some(p) => g
                    .share_file_in_conversation(msg.conv, p, &msg.text, &msg.approvals)
                    .await
                    .map(|s| guide_client::missed_note(&s.missed)),
                None => g
                    .send_message(msg.conv, &msg.text, msg.reply_to, vec![], &msg.approvals)
                    .await
                    .map(|_| None),
            };
            match r {
                Ok(missed) => {
                    o.emit(Evt::Posted { conv: msg.conv, missed });
                    open_chat(&g, &o, msg.conv).await;
                    if msg.file.is_some() {
                        refresh(&g, &o).await;
                    }
                }
                Err(ClientError::TrustRequired(pending)) => o.emit(Evt::TrustNeeded { msg, pending }),
                Err(e) => o.emit(Evt::PostFailed { err: (&e).into() }),
            }
        }
        _ => {}
    }
}

async fn chats(g: &Guide, o: &Out) {
    let _ = g.sync_messages().await;
    match g.conversations().await {
        Ok(c) => o.emit(Evt::Chats(c)),
        Err(e) => o.err(&e),
    }
}

async fn open_chat(g: &Guide, o: &Out, conv: Uuid) {
    let view = match g.conversation(conv).await {
        Ok(v) => v,
        Err(e) => return o.err(&e),
    };
    if let Err(e) = g.sync_conversation(conv).await {
        o.err(&e);
    }
    let _ = g.mark_read(conv);
    match g.conversation_messages(conv) {
        Ok(messages) => o.emit(Evt::Chat { view, messages }),
        Err(e) => o.err(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 5-step wizard from disk only: no config → institution; CSR enrollment sent (device id,
    /// no certificate) → awaiting approval; certificate installed → sign in; a manually imported
    /// certificate without a device id → enrollment.
    #[test]
    fn wizard_step_from_profile_files() {
        let root = std::env::temp_dir().join(format!("guide-desktop-step-{}", std::process::id()));
        let p = Profile::open_in(&root, "t").unwrap();
        assert_eq!(derive_step(&p), Step::Institution);
        let mut c = guide_client::Config {
            edge_url: "https://guide.test:8443".into(),
            ca_path: root.join("ca.crt"),
            username: None,
            user_id: None,
            device_id: None,
            key_version: 1,
            device_fingerprint: None,
        };
        p.save_config(&c).unwrap();
        assert_eq!(derive_step(&p), Step::Enroll);
        c.device_id = Some(Uuid::new_v4());
        c.device_fingerprint = Some("abcd".into());
        p.save_config(&c).unwrap();
        assert_eq!(derive_step(&p), Step::Awaiting);
        std::fs::write(p.cert_path(), b"cert").unwrap();
        assert_eq!(derive_step(&p), Step::Login);
        c.device_id = None;
        p.save_config(&c).unwrap();
        assert_eq!(derive_step(&p), Step::Enroll);
        let _ = std::fs::remove_dir_all(&root);
    }
}
