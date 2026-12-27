//! egui screens. No network, key or crypto work here: everything goes through `Worker`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::Instant;

use eframe::egui::{self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, Stroke, Ui, Vec2};
use guide_client::journal::JournalEntry;
use guide_client::localstore::{SenderTrust, StoredMessage, TransferMeta};
use guide_client::profile::TrustStatus;
use guide_client::{ChatSummary, PendingTrust, Progress, TrustDecision};
use guide_contracts::{
    ConversationKind, ConversationView, DirectoryEntry, MeView, MemberRole, Route, TransferState, TransferView,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::assets;
use crate::logic::{self, OutAction, Tone, UiError, tr_upper};
use crate::theme::{self, INK, LINE, MUTED, NIGHT, STEEL, SURFACE};
use crate::worker::{Cmd, Evt, Info, Outgoing, Step, Worker};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Send,
    Inbox,
    Outbox,
    Messages,
    Settings,
}

#[derive(Default)]
struct Meter {
    last: Option<(Instant, u64)>,
    rate: f64,
}
impl Meter {
    fn feed(&mut self, done: u64) {
        let now = Instant::now();
        if let Some((t, d)) = self.last {
            let dt = now.duration_since(t).as_secs_f64();
            if dt >= 0.25 && done >= d {
                let r = (done - d) as f64 / dt;
                self.rate = if self.rate == 0.0 { r } else { 0.7 * self.rate + 0.3 * r };
                self.last = Some((now, done));
            }
        } else {
            self.last = Some((now, done));
        }
    }
}

struct OutRow {
    path: Option<PathBuf>,
    file_name: String,
    recipient: Option<DirectoryEntry>,
    stage: &'static str,
    done: u64,
    total: u64,
    meter: Meter,
    state: Option<TransferState>,
    route: Route,
    /// Fallback reason or selected direct pair (shown next to the route).
    route_note: Option<String>,
    changed: Instant,
    local_err: Option<UiError>,
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum NewChat {
    #[default]
    None,
    Direct,
    Group,
}

/// What continues once the user has confirmed the fingerprints.
enum TrustFor {
    Post(Outgoing),
    Receive { id: Uuid, dir: PathBuf },
}

struct TrustAsk {
    then: TrustFor,
    pending: Vec<PendingTrust>,
    confirmed: bool,
}

/// Messages tab state.
#[derive(Default)]
struct Chat {
    list: Vec<ChatSummary>,
    selected: Option<Uuid>,
    view: Option<ConversationView>,
    messages: Vec<StoredMessage>,
    compose: String,
    reply_to: Option<Uuid>,
    attach: Option<(PathBuf, u64)>,
    attach_err: Option<String>,
    posting: bool,
    post_err: Option<UiError>,
    new_chat: NewChat,
    group_title: String,
    picked: std::collections::BTreeSet<Uuid>,
    manage: bool,
    /// Set when showing only the local copy without an edge session.
    offline: Option<String>,
    loaded: bool,
}

#[derive(Default)]
struct Wizard {
    edge: String,
    ca: Option<PathBuf>,
    csr: Option<PathBuf>,
    cert_fp: Option<String>,
    code: String,
    user: String,
    pass: Zeroizing<String>,
    device: String,
    device_fp: Option<String>,
    awaiting: bool,
    busy: bool,
    /// "Gelişmiş": the manual CSR → signed certificate → enroll flow.
    advanced: bool,
    /// Set right after approval: the installed certificate's fingerprint (step 4).
    approved: Option<String>,
    last_poll: Option<Instant>,
    /// No pending CSR enrollment (manual flow): approval is probed by signing in.
    manual_wait: bool,
    rejected: bool,
}

pub struct App {
    worker: Worker,
    rx: Receiver<Evt>,
    offset: time::UtcOffset,
    keystore_missing: Option<String>,
    profile_in_use: Option<UiError>,
    /// Open fingerprint prompts; the first one is on screen.
    trust: Vec<TrustAsk>,
    step: Option<Step>,
    wiz: Wizard,
    me: Option<(MeView, Info)>,
    /// Window focus as of the last frame (read reports only go out while focused).
    focused: bool,
    tab: Tab,
    banner: Option<(Tone, String, String)>,
    directory: Vec<(DirectoryEntry, TrustStatus)>,
    selected: Option<usize>,
    trust_ok: bool,
    file: Option<(PathBuf, u64)>,
    file_err: Option<String>,
    /// Sends whose transfer id is not known yet (several may run at once).
    preparing: Vec<(PathBuf, DirectoryEntry)>,
    meta: HashMap<Uuid, TransferMeta>,
    chat: Chat,
    outs: HashMap<Uuid, OutRow>,
    outbox: Vec<TransferView>,
    inbox: Vec<TransferView>,
    journal: Vec<JournalEntry>,
    receiving: HashMap<Uuid, (u64, u64, Meter)>,
    receive_result: HashMap<Uuid, Result<String, UiError>>,
    health: Option<Result<String, UiError>>,
    online: Option<bool>,
    /// The live connection ended for good (revoked, refresh refused): only a new sign-in helps.
    session_ended: bool,
    confirm_close: bool,
    allow_close: bool,
    last_refresh: Instant,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, profile: String, offset: time::UtcOffset, offline: bool) -> Self {
        theme::install(&cc.egui_ctx);
        assets::install(&cc.egui_ctx);
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = cc.egui_ctx.clone();
        let worker = Worker::spawn(profile.clone(), tx, std::sync::Arc::new(move || ctx.request_repaint()));
        if offline {
            worker.send(Cmd::Offline);
        }
        Self::with_worker(worker, rx, format!("{profile}-masaustu"), offset)
    }

    fn with_worker(worker: Worker, rx: Receiver<Evt>, device: String, offset: time::UtcOffset) -> Self {
        Self {
            worker,
            rx,
            offset,
            keystore_missing: None,
            profile_in_use: None,
            trust: vec![],
            step: None,
            wiz: Wizard {
                device,
                ..Default::default()
            },
            me: None,
            focused: true,
            tab: Tab::Send,
            banner: None,
            directory: vec![],
            selected: None,
            trust_ok: false,
            file: None,
            file_err: None,
            preparing: vec![],
            meta: HashMap::new(),
            chat: Chat::default(),
            outs: HashMap::new(),
            outbox: vec![],
            inbox: vec![],
            journal: vec![],
            receiving: HashMap::new(),
            receive_result: HashMap::new(),
            health: None,
            online: None,
            session_ended: false,
            confirm_close: false,
            allow_close: false,
            last_refresh: Instant::now(),
        }
    }

    fn error(&mut self, e: UiError) {
        self.wiz.busy = false;
        if self.wiz.awaiting && e.is_device_pending() {
            self.banner = Some((Tone::Warn, "Cihaz henüz onaylanmadı.".into(), e.suggestion));
            return;
        }
        if e.is_device_pending() {
            self.wiz.awaiting = true;
        }
        self.banner = Some((Tone::Err, e.text().to_owned(), e.note));
    }

    /// Everything that belongs to the signed-in user goes; the next account starts empty.
    fn clear_session(&mut self) {
        self.me = None;
        self.online = None;
        self.session_ended = false;
        self.banner = None;
        self.chat = Chat::default();
        self.trust.clear();
        self.directory.clear();
        self.selected = None;
        self.trust_ok = false;
        self.file = None;
        self.file_err = None;
        self.preparing.clear();
        self.meta.clear();
        self.outs.clear();
        self.outbox.clear();
        self.inbox.clear();
        self.journal.clear();
        self.receiving.clear();
        self.receive_result.clear();
        self.health = None;
    }

    fn live_state(&self) -> (Tone, &'static str) {
        match self.online {
            _ if self.session_ended => (Tone::Err, "Bağlantı sona erdi"),
            Some(true) => (Tone::Ok, "Bağlı"),
            Some(false) => (Tone::Warn, "Yeniden bağlanıyor"),
            None => (Tone::Muted, "Bilinmiyor"),
        }
    }

    fn unfinished(&self) -> usize {
        let sending = self.preparing.len();
        let uploads = self
            .outs
            .values()
            .filter(|r| {
                r.state.is_none_or(|s| {
                    matches!(
                        s,
                        TransferState::Preparing
                            | TransferState::Negotiating
                            | TransferState::Direct
                            | TransferState::Uploading
                    )
                })
            })
            .count();
        let journal = self
            .journal
            .iter()
            .filter(|e| !matches!(e.stage, guide_client::journal::Stage::ReceiptSent))
            .count();
        sending + uploads + self.receiving.len() + journal
    }

    fn out_row(&mut self, id: Uuid) -> &mut OutRow {
        let name = self.meta.get(&id).map(|m| m.file_name.clone());
        self.outs.entry(id).or_insert_with(|| OutRow {
            file_name: name.unwrap_or_else(|| "—".into()),
            path: None,
            recipient: None,
            stage: "Hazırlanıyor",
            done: 0,
            total: 0,
            meter: Meter::default(),
            state: None,
            route: Route::None,
            route_note: None,
            changed: Instant::now(),
            local_err: None,
        })
    }

    fn handle(&mut self, ev: Evt) {
        match ev {
            Evt::KeyStoreMissing(s) => {
                self.profile_in_use = None;
                self.keystore_missing = Some(s);
            }
            Evt::ProfileInUse(e) => self.profile_in_use = Some(e),
            Evt::Step {
                step,
                csr,
                username,
                fingerprint,
            } => {
                self.profile_in_use = None;
                self.step = Some(step);
                self.wiz.busy = false;
                if fingerprint.is_some() && self.wiz.device_fp.is_none() {
                    self.wiz.device_fp = fingerprint;
                }
                if step == Step::Awaiting && self.wiz.last_poll.is_none() {
                    // First poll after one interval: the fingerprint is already on screen.
                    self.wiz.last_poll = Some(Instant::now());
                }
                if csr.is_some() {
                    self.wiz.csr = csr;
                }
                if let Some(u) = username.filter(|_| self.wiz.user.is_empty()) {
                    self.wiz.user = u;
                }
            }
            Evt::CsrReady(p) => {
                self.wiz.busy = false;
                self.wiz.csr = Some(p);
            }
            Evt::CertImported(fp) => {
                self.wiz.cert_fp = Some(fp);
                self.banner = None;
            }
            Evt::Enrolled { fingerprint } => {
                self.wiz.busy = false;
                self.wiz.device_fp = fingerprint;
                self.wiz.awaiting = true;
                self.wiz.manual_wait = self.wiz.cert_fp.is_some();
                self.step = Some(if self.wiz.manual_wait {
                    Step::Login
                } else {
                    Step::Awaiting
                });
                self.wiz.last_poll = Some(Instant::now());
                self.banner = None;
            }
            Evt::Pending { fingerprint } => {
                self.wiz.busy = false;
                if fingerprint.is_some() {
                    self.wiz.device_fp = fingerprint;
                }
            }
            Evt::Approved { cert_fingerprint } => {
                self.wiz.busy = false;
                self.wiz.awaiting = false;
                self.wiz.approved = Some(cert_fingerprint.unwrap_or_default());
            }
            Evt::Rejected => {
                self.wiz.busy = false;
                self.wiz.rejected = true;
            }
            Evt::PollUnavailable => {
                self.wiz.busy = false;
                self.wiz.manual_wait = true;
            }
            Evt::LoggedIn(me, info) => {
                self.wiz = Wizard {
                    device: std::mem::take(&mut self.wiz.device),
                    user: me.username.clone(),
                    ..Default::default()
                };
                self.me = Some((me, info));
                self.banner = None;
                self.online = Some(true);
                self.session_ended = false;
                self.chat = Chat::default();
                self.worker.send(Cmd::Directory);
                self.worker.send(Cmd::Health);
                self.worker.send(Cmd::Chats);
            }
            Evt::LoggedOut => self.clear_session(),
            Evt::Directory(d) => {
                self.directory = d;
                self.selected = None;
            }
            Evt::Lists { inbox, outbox, journal } => {
                for v in &outbox {
                    if let Some(r) = self.outs.get_mut(&v.transfer_id) {
                        if r.state != Some(v.state) {
                            r.changed = Instant::now();
                        }
                        r.state = Some(v.state);
                        r.route = v.route;
                    }
                }
                self.inbox = inbox;
                self.outbox = outbox;
                self.journal = journal;
            }
            Evt::SendDone { path, result } => {
                let bound = match &result {
                    Ok(v) => Some(v.transfer_id),
                    Err(_) => self
                        .outs
                        .iter()
                        .find(|(_, r)| r.path.as_ref() == Some(&path) && r.state.is_none_or(|s| !s.is_terminal()))
                        .map(|(id, _)| *id),
                };
                if let Some(i) = self.preparing.iter().position(|(p, _)| *p == path) {
                    self.preparing.remove(i);
                }
                match result {
                    Ok(v) => {
                        let r = self.out_row(v.transfer_id);
                        r.state = Some(v.state);
                        r.route = v.route;
                        r.local_err = None;
                        r.changed = Instant::now();
                        self.banner = Some((
                            Tone::Ok,
                            format!(
                                "{} gönderildi: {}",
                                path.file_name().unwrap_or_default().to_string_lossy(),
                                logic::state_label(v.state).0
                            ),
                            String::new(),
                        ));
                    }
                    Err(e) => match bound.and_then(|id| self.outs.get_mut(&id)) {
                        Some(r) => {
                            r.local_err = Some(e.clone());
                            self.error(e);
                        }
                        None => self.error(e),
                    },
                }
            }
            Evt::Updated(v) => {
                if let Some(r) = self.outs.get_mut(&v.transfer_id) {
                    r.state = Some(v.state);
                    r.local_err = None;
                    r.changed = Instant::now();
                }
                self.worker.send(Cmd::Refresh);
            }
            Evt::Received { id, path, status, .. } => {
                self.receiving.remove(&id);
                self.receive_result
                    .insert(id, Ok(format!("{status}: {}", path.display())));
            }
            Evt::ReceiveFailed { id, err } => {
                self.receiving.remove(&id);
                self.receive_result.insert(id, Err(err));
            }
            Evt::SenderChanged { id, dir, pending, err } => {
                self.receiving.remove(&id);
                self.receive_result.insert(id, Err(err));
                self.trust.push(TrustAsk {
                    then: TrustFor::Receive { id, dir },
                    pending: vec![pending],
                    confirmed: false,
                });
            }
            Evt::Health(h) => self.health = Some(h),
            Evt::WatchEnded(_) => self.session_ended = true,
            Evt::Error(e) => {
                self.chat.posting = false;
                self.error(e)
            }
            Evt::Progress(p) => self.progress(p),
            Evt::TransferMeta(list) => {
                for m in list {
                    if let Some(r) = self.outs.get_mut(&m.transfer_id)
                        && r.file_name == "—"
                    {
                        r.file_name = m.file_name.clone();
                    }
                    self.meta.insert(m.transfer_id, m);
                }
            }
            Evt::Offline { chats, reason } => {
                self.chat.list = chats;
                self.chat.offline = Some(reason);
                self.chat.loaded = true;
            }
            Evt::ReadReceipts(s) => {
                if let Some((me, _)) = self.me.as_mut() {
                    me.read_receipts = Some(s);
                }
            }
            Evt::Chats(list) => {
                self.chat.list = list;
                self.chat.loaded = true;
            }
            Evt::Chat { view, messages } => {
                if self.chat.selected == Some(view.conversation_id) {
                    self.chat.messages = messages;
                    if let Some(c) = self
                        .chat
                        .list
                        .iter_mut()
                        .find(|c| c.view.conversation_id == view.conversation_id)
                    {
                        c.unread = 0;
                        c.view = view.clone();
                    }
                    self.chat.view = Some(view.clone());
                    if self.tab == Tab::Messages && self.focused {
                        self.worker.send(Cmd::MarkRead(view.conversation_id));
                    }
                }
            }
            Evt::ChatLocal { conv, messages } => {
                if self.chat.selected == Some(conv) {
                    self.chat.view = self
                        .chat
                        .list
                        .iter()
                        .find(|c| c.view.conversation_id == conv)
                        .map(|c| c.view.clone());
                    self.chat.messages = messages;
                }
            }
            Evt::ChatCreated(v) => {
                self.chat.new_chat = NewChat::None;
                self.chat.picked.clear();
                self.chat.group_title.clear();
                self.chat.selected = Some(v.conversation_id);
                self.chat.view = Some(v);
                self.chat.messages.clear();
            }
            Evt::TrustNeeded { msg, pending } => {
                self.chat.posting = false;
                self.trust.push(TrustAsk {
                    then: TrustFor::Post(msg),
                    pending,
                    confirmed: false,
                });
            }
            Evt::Posted { conv, missed } => {
                if let Some(note) = missed {
                    self.banner = Some((Tone::Warn, "Dosya bazı cihazlara ulaşmadı.".into(), note));
                }
                self.chat.posting = false;
                self.chat.post_err = None;
                if self.chat.selected == Some(conv) {
                    self.chat.compose.clear();
                    self.chat.reply_to = None;
                    self.chat.attach = None;
                }
            }
            Evt::PostFailed { err, .. } => {
                self.chat.posting = false;
                self.chat.post_err = Some(err);
            }
            Evt::Left(conv) => {
                if self.chat.selected == Some(conv) {
                    self.chat.selected = None;
                    self.chat.view = None;
                    self.chat.messages.clear();
                    self.chat.manage = false;
                }
            }
        }
    }

    fn progress(&mut self, p: Progress) {
        match p {
            Progress::Sealing {
                transfer_id,
                done,
                total,
            } => {
                let r = self.out_row(transfer_id);
                r.stage = "Şifreleniyor (hazırlama)";
                r.done = done;
                r.total = total;
                r.meter.feed(done);
            }
            Progress::Uploading {
                transfer_id,
                done,
                total,
            } => {
                let r = self.out_row(transfer_id);
                if r.stage != "Yükleniyor" {
                    r.meter = Meter::default();
                    r.changed = Instant::now();
                }
                r.stage = "Yükleniyor";
                r.done = done;
                r.total = total;
                r.meter.feed(done);
            }
            Progress::Downloading {
                transfer_id,
                done,
                total,
            } => {
                let e = self.receiving.entry(transfer_id).or_insert((0, 0, Meter::default()));
                e.0 = done;
                e.1 = total;
                e.2.feed(done);
            }
            Progress::SendStarted {
                transfer_id,
                file_name,
                recipient,
            } => {
                let pos = self
                    .preparing
                    .iter()
                    .position(|(p, e)| path_name(p) == file_name && e.display_name == recipient)
                    .or(if self.preparing.is_empty() { None } else { Some(0) });
                let bound = pos.map(|i| self.preparing.remove(i));
                let r = self.out_row(transfer_id);
                r.file_name = file_name;
                if let Some((p, e)) = bound {
                    r.path = Some(p);
                    r.recipient = Some(e);
                }
            }
            Progress::MessagesSynced { conversations, .. } => {
                if self.chat.selected.is_some_and(|c| conversations.contains(&c)) && self.tab == Tab::Messages {
                    self.worker.send(Cmd::OpenChat(self.chat.selected.unwrap()));
                }
                self.worker.send(Cmd::Chats);
            }
            Progress::ReceiptsChanged { conversation_id } => {
                if self.chat.selected == Some(conversation_id) && self.tab == Tab::Messages {
                    self.worker.send(Cmd::OpenChat(conversation_id));
                }
            }
            Progress::ConversationChanged { .. } => {
                self.worker.send(Cmd::Chats);
                if let Some(c) = self.chat.selected.filter(|_| self.tab == Tab::Messages) {
                    self.worker.send(Cmd::OpenChat(c));
                }
            }
            Progress::MessageSent { .. } => {}
            Progress::State {
                transfer_id,
                state,
                route,
            } => {
                let mine = self.outs.contains_key(&transfer_id);
                if mine {
                    let r = self.out_row(transfer_id);
                    r.state = Some(state);
                    r.stage = logic::state_label(state).0;
                    r.route = route;
                    r.changed = Instant::now();
                }
            }
            Progress::RouteFallback { transfer_id, reason } => {
                if let Some(r) = self.outs.get_mut(&transfer_id) {
                    r.route = Route::Tcp;
                    let code = serde_json::to_value(reason)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    r.route_note = logic::fallback_label(&code).map(|l| format!("geçiş nedeni: {l}"));
                }
            }
            Progress::DirectPath { evidence: e } => {
                if let Some(r) = self.outs.get_mut(&e.transfer_id)
                    && e.outcome == "DELIVERED_DIRECT"
                {
                    r.route = Route::P2p;
                    r.route_note = Some(format!(
                        "{} ↔ {} ({}), {}",
                        e.local_ip,
                        e.remote_ip,
                        e.remote_scope,
                        logic::format_bytes(e.channel_bytes_sent)
                    ));
                }
            }
            Progress::ReceiptPending { transfer_id, error } => {
                self.receive_result.insert(
                    transfer_id,
                    Err(UiError {
                        code: "RECEIPT_PENDING".into(),
                        detail: error,
                        suggestion: "Dosya kaydedildi, teslim onayı henüz gönderilemedi.".into(),
                        note: "Bağlantı düzelince “Teslim onayını yeniden gönder” düğmesini kullanın.".into(),
                        retryable: true,
                        status: None,
                    }),
                );
            }
            Progress::Event { kind, .. } => {
                self.online = Some(true);
                if kind.starts_with("transfer.") {
                    self.worker.send(Cmd::Refresh);
                }
                if kind == guide_contracts::events::POLICY_CHANGED {
                    // The organisation may have turned read receipts on or off.
                    self.worker.send(Cmd::ReadReceipts);
                }
            }
            Progress::Reconnecting { .. } => self.online = Some(false),
            Progress::ReceiveFailed {
                transfer_id,
                code,
                suggestion,
            } => {
                self.receive_result.insert(
                    transfer_id,
                    Err(UiError {
                        detail: code.clone(),
                        code,
                        suggestion: suggestion.into(),
                        note: String::new(),
                        retryable: false,
                        status: None,
                    }),
                );
            }
            Progress::Published { .. } | Progress::ReceiptSent { .. } => self.worker.send(Cmd::Refresh),
        }
    }
}

// ------------------------------------------------------------------ widgets

fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn section_title(ui: &mut Ui, t: &str) {
    ui.label(
        RichText::new(tr_upper(t))
            .font(FontId::new(20.0, theme::display()))
            .color(INK),
    );
}

fn label_small(ui: &mut Ui, t: &str) {
    ui.label(
        RichText::new(tr_upper(t))
            .font(FontId::new(11.5, theme::bold()))
            .color(MUTED),
    );
}

fn badge(ui: &mut Ui, text: &str, t: Tone) {
    badge_icon(ui, logic::badge_icon(text, t), text, t);
}

fn badge_icon(ui: &mut Ui, icon: Option<&str>, text: &str, t: Tone) {
    let (fg, bg) = theme::tone(t);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg.gamma_multiply(0.35)))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                if let Some(i) = icon {
                    assets::show_icon(ui, i, 16.0);
                }
                ui.label(RichText::new(text).color(fg).font(FontId::new(12.5, theme::bold())));
            });
        });
}

/// Empty list: the bos-durum drawing above a Turkish sentence (the text is a real label).
fn empty_state(ui: &mut Ui, text: &str) {
    ui.vertical_centered(|ui| {
        if let Some(a) = assets::get() {
            ui.add(egui::Image::new(egui::load::SizedTexture::new(
                a.bos_durum.id(),
                Vec2::new(170.0, 65.0),
            )));
        }
        ui.label(RichText::new(text).color(MUTED));
    });
}

fn primary(ui: &mut Ui, text: &str, enabled: bool) -> bool {
    let label = RichText::new(tr_upper(text))
        .color(Color32::WHITE)
        .font(FontId::new(13.5, theme::bold()));
    let light = logic::action_icon(text).and_then(|i| assets::icon(&format!("{i}-light"), 16.0));
    let b = match light {
        Some(img) => egui::Button::image_and_text(img, label),
        None => egui::Button::new(label),
    }
    .fill(if enabled { INK } else { theme::LINE_STRONG })
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(2));
    ui.add_enabled(enabled, b).clicked()
}

fn secondary(ui: &mut Ui, text: &str, enabled: bool) -> bool {
    let label = RichText::new(text).color(if enabled { INK } else { MUTED });
    let b = match logic::action_icon(text).and_then(|i| assets::icon(i, 16.0)) {
        Some(img) => egui::Button::image_and_text(img, label),
        None => egui::Button::new(label),
    }
    .fill(SURFACE)
    .stroke(Stroke::new(1.0, theme::LINE_STRONG))
    .corner_radius(CornerRadius::same(2));
    ui.add_enabled(enabled, b).clicked()
}

fn kv(ui: &mut Ui, k: &str, v: impl Into<String>) {
    ui.horizontal(|ui| {
        ui.add_sized([180.0, 20.0], egui::Label::new(RichText::new(k).color(MUTED)));
        ui.label(v.into());
    });
}

fn text_field(ui: &mut Ui, label: &str, v: &mut String, password: bool, hint: &str) {
    label_small(ui, label);
    Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, theme::LINE_STRONG))
        .corner_radius(CornerRadius::same(2))
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::singleline(v)
                    .password(password)
                    .hint_text(hint)
                    .desired_width(420.0)
                    .frame(egui::Frame::NONE)
                    .margin(Margin::symmetric(8, 6)),
            );
        });
}

fn path_name(p: &std::path::Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

// ------------------------------------------------------------------ app

impl eframe::App for App {
    #[allow(deprecated)]
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        while let Ok(ev) = self.rx.try_recv() {
            self.handle(ev);
        }
        let ctx = ui.ctx().clone();
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        if focused
            && !self.focused
            && self.tab == Tab::Messages
            && let Some(c) = self.chat.selected
        {
            // Back in the foreground with a chat open: what is on screen counts as read now.
            self.worker.send(Cmd::MarkRead(c));
        }
        self.focused = focused;
        if self.me.is_some() && !self.session_ended && self.last_refresh.elapsed().as_secs() >= 15 {
            self.last_refresh = Instant::now();
            self.worker.send(Cmd::Refresh);
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(
            if !self.preparing.is_empty() || !self.receiving.is_empty() {
                250
            } else {
                1000
            },
        ));

        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && self.unfinished() > 0 {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirm_close = true;
        }

        self.masthead(ui);
        egui::CentralPanel::default()
            .frame(Frame::new().fill(theme::CANVAS).inner_margin(Margin::symmetric(28, 20)))
            .show(ui, |ui| {
                if let Some((t, msg, hint)) = self.banner.clone() {
                    let (fg, bg) = theme::tone(t);
                    Frame::new()
                        .fill(bg)
                        .stroke(Stroke::new(1.0, fg.gamma_multiply(0.4)))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&msg).color(fg).font(FontId::new(14.0, theme::bold())));
                                    if !hint.is_empty() {
                                        ui.label(RichText::new(&hint).color(fg));
                                    }
                                });
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    if ui.small_button("Kapat").clicked() {
                                        self.banner = None;
                                    }
                                });
                            });
                        });
                    ui.add_space(10.0);
                }
                if let Some(e) = &self.profile_in_use {
                    card(ui, |ui| {
                        section_title(ui, "Profil başka bir yerde açık");
                        ui.label(&e.detail);
                        ui.label(&e.suggestion);
                    });
                } else if let Some(help) = &self.keystore_missing {
                    card(ui, |ui| {
                        section_title(ui, "Korumalı anahtar deposu gerekli");
                        ui.label(help);
                    });
                } else if self.me.is_none() && self.chat.offline.is_some() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(tr_upper("Mesajlar · bağlantı yok"))
                                .font(FontId::new(15.0, theme::display()))
                                .color(INK),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if secondary(ui, "Girişe dön", true) {
                                self.chat = Chat::default();
                            }
                        });
                    });
                    ui.add_space(8.0);
                    self.messages_screen(ui);
                } else if self.me.is_none() {
                    if let Some(a) = assets::get() {
                        let rect = ui.max_rect().expand2(Vec2::new(28.0, 20.0));
                        assets::paint_cover(ui, &a.giris, rect);
                    }
                    egui::ScrollArea::vertical().show(ui, |ui| self.wizard(ui));
                } else {
                    if self.session_ended {
                        self.session_ended_bar(ui);
                    }
                    self.tabs(ui);
                    ui.add_space(12.0);
                    if self.tab != Tab::Messages {
                        egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                            Tab::Send => self.send_screen(ui),
                            Tab::Inbox => self.inbox_screen(ui),
                            Tab::Outbox => self.outbox_screen(ui),
                            Tab::Messages => {}
                            Tab::Settings => self.settings_screen(ui),
                        });
                    }
                    if self.tab == Tab::Messages {
                        self.messages_screen(ui);
                    }
                }
            });

        self.trust_modal(&ctx);
        if self.confirm_close {
            egui::Modal::new(egui::Id::new("close")).show(&ctx, |ui| {
                ui.set_width(420.0);
                section_title(ui, "Tamamlanmamış işler var");
                ui.label(format!(
                    "{} iş henüz bitmedi (gönderim hazırlığı, yükleme, indirme veya teslim onayı). Uygulama kapanırsa işler durur; şifreli yerel kopya korunur ve sonraki girişte kaldığı yerden sürdürülür.",
                    self.unfinished()
                ));
                ui.horizontal(|ui| {
                    if primary(ui, "Açık kalsın", true) {
                        self.confirm_close = false;
                    }
                    if secondary(ui, "Yine de çık", true) {
                        self.allow_close = true;
                        self.confirm_close = false;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
        }
    }
}

impl App {
    fn masthead(&mut self, ui: &mut Ui) {
        egui::Panel::top("masthead")
            .exact_size(59.0)
            .frame(Frame::new().fill(NIGHT).inner_margin(Margin::symmetric(24, 0)))
            .show(ui, |ui| {
                let full = ui.max_rect();
                if let Some(a) = assets::get() {
                    let band = full.expand2(Vec2::new(24.0, 0.0));
                    let h = band.height();
                    let tile = Vec2::new(h * a.serit.resolution()[0] as f32 / a.serit.resolution()[1] as f32, h);
                    assets::paint_tiled(ui, &a.serit, band, tile, Color32::WHITE);
                }
                ui.painter().line_segment(
                    [
                        egui::pos2(full.left() - 24.0, full.bottom() - 1.5),
                        egui::pos2(full.right() + 24.0, full.bottom() - 1.5),
                    ],
                    Stroke::new(3.0, STEEL),
                );
                ui.horizontal_centered(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(32.0), egui::Sense::hover());
                    theme::paint_logo(ui.painter(), r.min, 32.0, Color32::WHITE);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("GUIDE")
                            .font(FontId::new(24.0, theme::serif()))
                            .color(Color32::WHITE),
                    );
                    ui.add_space(6.0);
                    let (r, _) = ui.allocate_exact_size(Vec2::new(1.0, 22.0), egui::Sense::hover());
                    ui.painter().rect_filled(r, 0.0, Color32::from_gray(0x44));
                    ui.label(
                        RichText::new("Kurum içi güvenli dosya paylaşımı")
                            .color(theme::LINE_STRONG)
                            .size(13.0),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some((me, info)) = &self.me {
                            let (t, txt) = self.live_state();
                            ui.label(RichText::new(format!("● {txt}")).color(theme::tone(t).1));
                            ui.label(
                                RichText::new(format!("{} · profil {}", me.display_name, info.profile))
                                    .color(theme::LINE_STRONG)
                                    .size(13.0),
                            );
                        }
                    });
                });
            });
    }

    /// Shown until the user signs in again: nothing reconnects by itself any more.
    fn session_ended_bar(&mut self, ui: &mut Ui) {
        let (fg, bg) = theme::tone(Tone::Err);
        Frame::new()
            .fill(bg)
            .stroke(Stroke::new(1.0, fg.gamma_multiply(0.4)))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Bağlantı sona erdi. Yeniden giriş yapın.")
                            .color(fg)
                            .font(FontId::new(14.0, theme::bold())),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary(ui, "Girişe dön", !self.wiz.busy) {
                            // The worker keeps the old session until logout; login alone is ignored.
                            self.wiz.busy = true;
                            self.worker.send(Cmd::Logout);
                        }
                    });
                });
            });
        ui.add_space(10.0);
    }

    fn tabs(&mut self, ui: &mut Ui) {
        let waiting = self.inbox.iter().filter(|t| t.state == TransferState::Queued).count();
        ui.horizontal(|ui| {
            let unread: u64 = self.chat.list.iter().map(|c| c.unread).sum();
            for (t, name) in [
                (Tab::Send, "Gönder".to_string()),
                (
                    Tab::Inbox,
                    if waiting > 0 {
                        format!("Gelen ({waiting})")
                    } else {
                        "Gelen".into()
                    },
                ),
                (Tab::Outbox, "Giden".into()),
                (
                    Tab::Messages,
                    if unread > 0 {
                        format!("Mesajlar ({unread})")
                    } else {
                        "Mesajlar".into()
                    },
                ),
                (Tab::Settings, "Ayarlar".into()),
            ] {
                let active = self.tab == t;
                let txt = RichText::new(tr_upper(&name))
                    .font(FontId::new(15.0, theme::display()))
                    .color(if active { INK } else { MUTED });
                let icon = match t {
                    Tab::Send => "send",
                    Tab::Inbox => "inbox",
                    Tab::Outbox => "outbox",
                    Tab::Messages => "chat",
                    Tab::Settings => "settings",
                };
                let r = ui.add(match assets::icon(icon, 20.0) {
                    Some(img) => egui::Button::image_and_text(img, txt).frame(false),
                    None => egui::Button::new(txt).frame(false),
                });
                if active {
                    ui.painter().line_segment(
                        [
                            r.rect.left_bottom() + Vec2::new(0.0, 3.0),
                            r.rect.right_bottom() + Vec2::new(0.0, 3.0),
                        ],
                        Stroke::new(2.0, STEEL),
                    );
                }
                if r.clicked() {
                    self.tab = t;
                    if t == Tab::Messages {
                        self.worker.send(Cmd::Chats);
                        if let Some(c) = self.chat.selected {
                            self.worker.send(Cmd::OpenChat(c));
                        }
                    } else if t != Tab::Send && t != Tab::Settings {
                        self.worker.send(Cmd::Refresh);
                    }
                }
                ui.add_space(12.0);
            }
        });
        let r = ui.available_rect_before_wrap();
        ui.painter().hline(r.x_range(), r.top() + 2.0, Stroke::new(1.0, LINE));
    }

    // -------------------------------------------------------------- wizard

    fn wizard(&mut self, ui: &mut Ui) {
        let step = self.step;
        let steps = ["Kurum adresi", "Kayıt", "Yönetici onayı", "Sertifika", "Giriş"];
        let current = match step {
            None | Some(Step::Institution) => 0,
            Some(Step::Enroll) => 1,
            Some(Step::Awaiting) => 2,
            Some(Step::Login) if self.wiz.awaiting => 2,
            Some(Step::Login) if self.wiz.approved.is_some() => 3,
            Some(Step::Login) => 4,
        };
        // Automatic polling while the administrator has not decided (edge limit 30/min/address).
        if current == 2 && !self.wiz.manual_wait && !self.wiz.rejected && !self.wiz.busy {
            let due = self.wiz.last_poll.is_none_or(|t| t.elapsed().as_secs() >= 3);
            if due {
                self.wiz.last_poll = Some(Instant::now());
                self.wiz.busy = true;
                self.worker.send(Cmd::Poll);
            }
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
        }
        // giris.webp under the wizard: dark, so the heading above the cards is light; forms stay in white cards.
        let on_texture = assets::get().is_some();
        ui.label(
            RichText::new(tr_upper("İlk kullanım"))
                .font(FontId::new(28.0, theme::display()))
                .color(if on_texture { Color32::WHITE } else { INK }),
        );
        ui.label(RichText::new("Bu cihazı kurumunuzun GUIDE sunucusuna bağlayın. Özel anahtarlar yalnız bu cihazın korumalı anahtar deposunda üretilir ve saklanır.").color(if on_texture { theme::LINE } else { MUTED }));
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            for (i, s) in steps.iter().enumerate() {
                let (tone, mark) = if i < current {
                    (Tone::Ok, "•")
                } else if i == current {
                    (Tone::Info, "›")
                } else {
                    (Tone::Muted, " ")
                };
                let (fg, bg) = theme::tone(tone);
                Frame::new()
                    .fill(if i == current { bg } else { SURFACE })
                    .stroke(Stroke::new(1.0, if i == current { STEEL } else { LINE }))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.label(RichText::new(format!("{} {}. {}", mark, i + 1, s)).color(fg).size(13.0));
                    });
            }
        });
        ui.add_space(12.0);
        card(ui, |ui| match current {
            0 => self.wiz_institution(ui),
            1 => self.wiz_enroll(ui),
            2 => self.wiz_awaiting(ui),
            3 => self.wiz_installed(ui),
            _ => self.wiz_login(ui),
        });
    }

    fn wiz_institution(&mut self, ui: &mut Ui) {
        section_title(ui, "1. Kurum adresi ve güven kökü (CA)");
        ui.label("Kurum yöneticinizden aldığınız GUIDE adresini ve kurum sertifika otoritesi (CA) dosyasını seçin. Sertifika doğrulaması kapatılamaz.");
        ui.add_space(6.0);
        text_field(
            ui,
            "Kurum adresi",
            &mut self.wiz.edge,
            false,
            "https://guide.kurum.local:8443",
        );
        label_small(ui, "Kurum CA dosyası");
        ui.horizontal(|ui| {
            if secondary(ui, "CA dosyası seç…", true)
                && let Some(p) = rfd::FileDialog::new()
                    .set_title("Kurum CA dosyası")
                    .add_filter("PEM", &["pem", "crt", "cer"])
                    .pick_file()
            {
                self.wiz.ca = Some(p);
            }
            ui.label(
                self.wiz
                    .ca
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "Seçilmedi".into()),
            );
        });
        ui.add_space(8.0);
        let check = logic::validate_edge_url(&self.wiz.edge);
        if let (Err(e), false) = (check, self.wiz.edge.is_empty()) {
            ui.label(RichText::new(e).color(theme::tone(Tone::Err).0));
        }
        if primary(ui, "Devam", check.is_ok() && self.wiz.ca.is_some() && !self.wiz.busy) {
            self.wiz.busy = true;
            self.worker.send(Cmd::Init {
                edge: self.wiz.edge.clone(),
                ca: self.wiz.ca.clone().unwrap(),
            });
        }
    }

    /// "Gelişmiş": the manual flow (CSR file → institution CA signs → import → enroll).
    fn wiz_manual_cert(&mut self, ui: &mut Ui) {
        ui.label("Elle akış: TLS anahtarı bu cihazda üretilir, yalnız imza isteği (CSR) dosyaya yazılır. CSR'yi kurum yöneticinize iletin, imzalı sertifikayı geri aldığınızda içe aktarın; sonra aşağıdaki kayıt bilgileriyle cihazı kaydedin.");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if secondary(ui, "CSR üret", !self.wiz.busy) {
                self.wiz.busy = true;
                self.worker.send(Cmd::MakeCsr);
            }
            if let Some(csr) = self.wiz.csr.clone()
                && secondary(ui, "CSR'yi farklı kaydet…", true)
                && let Some(dst) = rfd::FileDialog::new().set_file_name("guide-cihaz.csr.pem").save_file()
            {
                match std::fs::copy(&csr, &dst) {
                    Ok(_) => {
                        self.banner = Some((Tone::Ok, format!("CSR kaydedildi: {}", dst.display()), String::new()))
                    }
                    Err(e) => self.banner = Some((Tone::Err, format!("CSR kaydedilemedi: {e}"), String::new())),
                }
            }
            if secondary(ui, "İmzalı sertifikayı içe aktar…", self.wiz.csr.is_some())
                && let Some(p) = rfd::FileDialog::new()
                    .set_title("Kurumca imzalanmış cihaz sertifikası")
                    .add_filter("PEM", &["pem", "crt", "cer"])
                    .pick_file()
            {
                self.worker.send(Cmd::ImportCert(p));
            }
        });
        if let Some(csr) = &self.wiz.csr {
            kv(ui, "CSR dosyası", csr.display().to_string());
        }
        if let Some(fp) = &self.wiz.cert_fp {
            kv(ui, "İçe alınan sertifika izi", logic::group_fingerprint(fp));
        }
    }

    fn wiz_enroll(&mut self, ui: &mut Ui) {
        section_title(ui, "2. Kayıt kodu ve hesabınız");
        ui.label("Yöneticinin verdiği tek kullanımlık kayıt kodunu ve hesabınızı girin. Kurum dizini (LDAP) hesabınızla da kayıt olabilirsiniz. Cihaz anahtarları ve TLS anahtarı bu cihazda üretilir; sertifika yönetici onayından sonra kendiliğinden kurulur.");
        text_field(ui, "Kayıt kodu", &mut self.wiz.code, false, "ABCD-EFGH");
        text_field(
            ui,
            "Kullanıcı adı (yerel veya kurum dizini)",
            &mut self.wiz.user,
            false,
            "",
        );
        text_field(ui, "Parola", &mut self.wiz.pass, true, "");
        text_field(ui, "Cihaz adı", &mut self.wiz.device, false, "");
        let ok = logic::validate_enroll(&self.wiz.code, &self.wiz.user, &self.wiz.pass);
        let manual = self.wiz.cert_fp.is_some();
        let label = if manual {
            "Cihazı kaydet (içe alınan sertifikayla)"
        } else {
            "Cihazı kaydet"
        };
        if primary(ui, label, ok.is_ok() && !self.wiz.busy) {
            self.wiz.busy = true;
            let (code, user, pass, device) = (
                self.wiz.code.clone(),
                self.wiz.user.clone(),
                self.wiz.pass.clone(),
                self.wiz.device.clone(),
            );
            self.worker.send(if manual {
                Cmd::Enroll {
                    code,
                    user,
                    pass,
                    device,
                }
            } else {
                Cmd::EnrollCsr {
                    code,
                    user,
                    pass,
                    device,
                }
            });
        }
        ui.add_space(10.0);
        egui::CollapsingHeader::new("Gelişmiş: elle CSR ve sertifika")
            .default_open(self.wiz.advanced || manual)
            .show(ui, |ui| {
                self.wiz.advanced = true;
                self.wiz_manual_cert(ui);
            });
    }

    fn wiz_awaiting(&mut self, ui: &mut Ui) {
        section_title(ui, "3. Yönetici onayı bekleniyor");
        if self.wiz.rejected {
            badge(ui, "Kayıt reddedildi", Tone::Err);
            ui.label("Yönetici bu cihazın kaydını reddetti. Yeni bir kayıt kodu için yöneticinize başvurun.");
            ui.add_space(8.0);
            if primary(ui, "Yeni kodla yeniden dene", true) {
                self.restart_enrollment();
            }
            return;
        }
        badge(ui, "Onay bekleniyor", Tone::Warn);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            assets::show_icon(ui, "fingerprint", 22.0);
            ui.label(
                RichText::new("Yöneticinize bu izi ayrı kanaldan okuyun")
                    .font(FontId::new(18.0, theme::bold()))
                    .color(INK),
            );
        });
        ui.label(RichText::new("Telefonla ya da yüz yüze; e-posta veya sohbetle göndermeyin. Yönetici panelde gördüğü izle karşılaştırıp onaylar.").color(MUTED));
        ui.add_space(10.0);
        let fp = self
            .wiz
            .device_fp
            .clone()
            .map(|f| logic::group_fingerprint(&f))
            .unwrap_or_else(|| "…".into());
        let groups: Vec<&str> = fp.split(' ').collect();
        Frame::new()
            .fill(SURFACE)
            .stroke(Stroke::new(1.0, STEEL))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                for row in groups.chunks(4) {
                    ui.label(RichText::new(row.join("  ")).font(FontId::monospace(30.0)).color(INK));
                }
            });
        ui.add_space(10.0);
        if self.wiz.manual_wait {
            ui.label("Bu cihaz elle akışla kaydedildi; onayı giriş deneyerek denetleyin.");
            if self.wiz.pass.is_empty() {
                text_field(ui, "Parola", &mut self.wiz.pass, true, "");
            }
            if primary(ui, "Durumu yenile", !self.wiz.pass.is_empty() && !self.wiz.busy) {
                self.wiz.busy = true;
                self.worker.send(Cmd::Login {
                    user: self.wiz.user.clone(),
                    pass: self.wiz.pass.clone(),
                });
            }
        } else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new(
                        "Onay kendiliğinden denetleniyor (3 saniyede bir). Onaylanınca sertifika otomatik kurulur.",
                    )
                    .color(MUTED),
                );
            });
        }
    }

    /// After a rejection the client has already dropped the device id: back to step 2.
    fn restart_enrollment(&mut self) {
        self.wiz.rejected = false;
        self.wiz.awaiting = false;
        self.wiz.code.clear();
        self.wiz.device_fp = None;
        self.wiz.last_poll = None;
        self.banner = None;
        self.step = Some(Step::Enroll);
    }

    fn wiz_installed(&mut self, ui: &mut Ui) {
        section_title(ui, "4. Sertifika kuruldu");
        badge(ui, "Onaylandı", Tone::Ok);
        ui.label("Yönetici cihazı onayladı. Kurumun ara CA'sının imzaladığı cihaz sertifikası bu profile kuruldu; TLS anahtarı anahtar deposundan hiç çıkmadı.");
        if let Some(fp) = self.wiz.approved.clone().filter(|f| !f.is_empty()) {
            kv(ui, "Sertifika parmak izi", logic::group_fingerprint(&fp));
        }
        if primary(ui, "Girişe geç", true) {
            self.wiz.approved = None;
        }
    }

    fn wiz_login(&mut self, ui: &mut Ui) {
        section_title(ui, "Oturum aç");
        text_field(ui, "Kullanıcı adı", &mut self.wiz.user, false, "");
        text_field(ui, "Parola", &mut self.wiz.pass, true, "");
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
        if primary(
            ui,
            "Giriş",
            !self.wiz.user.is_empty() && !self.wiz.pass.is_empty() && !self.wiz.busy,
        ) || (enter && !self.wiz.pass.is_empty() && !self.wiz.busy)
        {
            self.wiz.busy = true;
            self.worker.send(Cmd::Login {
                user: self.wiz.user.clone(),
                pass: self.wiz.pass.clone(),
            });
        }
        ui.add_space(6.0);
        if secondary(ui, "Mesajları çevrimdışı görüntüle", true) {
            self.worker.send(Cmd::Offline);
        }
        ui.label(
            RichText::new("Edge'e ulaşılamıyorsa bu cihazdaki şifreli mesaj kopyasını salt okunur açar.")
                .color(MUTED)
                .size(12.0),
        );
    }

    // -------------------------------------------------------------- send

    fn take_file(&mut self, p: PathBuf) {
        match logic::validate_source(&p) {
            Ok(n) => {
                self.file = Some((p, n));
                self.file_err = None;
            }
            Err(e) => {
                self.file = None;
                self.file_err = Some(format!("{}: {e}", path_name(&p)));
            }
        }
    }

    fn send_screen(&mut self, ui: &mut Ui) {
        let dropped: Vec<PathBuf> = ui
            .ctx()
            .input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        if let Some(p) = dropped.into_iter().next() {
            self.take_file(p);
        }
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "Alıcı");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary(ui, "Dizini yenile", true) {
                        self.worker.send(Cmd::Directory);
                    }
                });
            });
            if self.directory.is_empty() {
                ui.label(RichText::new("Dizinde onaylı başka cihaz yok.").color(MUTED));
            }
            for (i, (e, t)) in self.directory.iter().enumerate() {
                let sel = self.selected == Some(i);
                let resp = Frame::new()
                    .fill(if sel { theme::tone(Tone::Info).1 } else { SURFACE })
                    .stroke(Stroke::new(1.0, if sel { STEEL } else { LINE }))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&e.display_name).font(FontId::new(14.5, theme::bold())));
                            ui.label(
                                RichText::new(format!("{} · anahtar sürümü {}", e.device_name, e.key_version))
                                    .color(MUTED),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| match t {
                                TrustStatus::Known => badge(ui, "Doğrulanmış anahtar", Tone::Ok),
                                TrustStatus::New => badge(ui, "İlk eşleşme: onay gerekir", Tone::Warn),
                                TrustStatus::Changed => badge(ui, "Anahtar değişti", Tone::Err),
                            });
                        });
                    });
                if resp.response.interact(egui::Sense::click()).clicked() {
                    self.selected = Some(i);
                    self.trust_ok = false;
                }
            }
        });
        ui.add_space(10.0);
        let selected = self.selected.and_then(|i| self.directory.get(i).cloned());
        if let Some((e, t)) = &selected {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    assets::show_icon(ui, "fingerprint", 20.0);
                    section_title(ui, "Parmak izi");
                });
                ui.label(
                    RichText::new(logic::group_fingerprint(&e.fingerprint))
                        .font(FontId::monospace(14.0))
                        .color(INK),
                );
                match t {
                    TrustStatus::Known => {
                        ui.label(
                            RichText::new("Bu anahtar daha önce onaylandı ve değişmedi.")
                                .color(theme::tone(Tone::Ok).0),
                        );
                    }
                    TrustStatus::New => {
                        ui.label("Bu alıcıyı ilk kez seçiyorsunuz. Parmak izini alıcıyla ayrı bir kanaldan (telefon, yüz yüze) karşılaştırın.");
                        ui.checkbox(&mut self.trust_ok, "Parmak izini alıcıyla karşılaştırdım, aynı.");
                    }
                    TrustStatus::Changed => {
                        ui.label(RichText::new("Uyarı: alıcının anahtarı önceki onayınızdan farklı. Yeni cihaz veya yeniden kurulum olabilir; aksi hâlde göndermeyin.").color(theme::tone(Tone::Err).0));
                        ui.checkbox(
                            &mut self.trust_ok,
                            "Yeni parmak izini alıcıyla ayrı kanaldan doğruladım.",
                        );
                    }
                }
            });
            ui.add_space(10.0);
        }
        card(ui, |ui| {
            section_title(ui, "Dosya");
            let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
            let (fg, bg) = theme::tone(if hovering { Tone::Info } else { Tone::Muted });
            Frame::new()
                .fill(bg)
                .stroke(Stroke::new(1.0, if hovering { STEEL } else { theme::LINE_STRONG }))
                .inner_margin(Margin::same(18))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("Dosyayı buraya sürükleyin").color(fg));
                        if secondary(ui, "Dosya seç…", true)
                            && let Some(p) = rfd::FileDialog::new().pick_file()
                        {
                            self.take_file(p);
                        }
                        ui.label(
                            RichText::new(format!(
                                "En çok {} bayt (1 GB), tek dosya",
                                logic::group_int(logic::MAX_FILE_BYTES)
                            ))
                            .color(MUTED)
                            .size(12.0),
                        );
                    });
                });
            if let Some(err) = &self.file_err {
                ui.label(RichText::new(err).color(theme::tone(Tone::Err).0));
            }
            if let Some((p, n)) = &self.file {
                kv(ui, "Seçilen dosya", path_name(p));
                kv(
                    ui,
                    "Boyut",
                    format!("{} ({} bayt)", logic::format_bytes(*n), logic::group_int(*n)),
                );
                kv(
                    ui,
                    "Beklenen rota",
                    "Uygunsa doğrudan, değilse kurum sunucusu üzerinden",
                );
                let rate = self.outs.values().map(|r| r.meter.rate).fold(0.0, f64::max);
                kv(
                    ui,
                    "Beklenen süre",
                    if rate > 0.0 {
                        format!(
                            "yaklaşık {} (son ölçülen hız)",
                            logic::format_duration(std::time::Duration::from_secs_f64(*n as f64 / rate))
                        )
                    } else {
                        "Ölçüm yok (ilk aktarımdan sonra tahmin edilir)".into()
                    },
                );
            }
        });
        ui.add_space(10.0);
        let ready = selected
            .as_ref()
            .is_some_and(|(_, t)| *t == TrustStatus::Known || self.trust_ok)
            && self.file.is_some();
        ui.horizontal(|ui| {
            if primary(ui, "Gönder", ready) {
                let (e, t) = selected.clone().unwrap();
                let (p, _) = self.file.take().unwrap();
                let decision = TrustDecision {
                    accept_new: t == TrustStatus::New && self.trust_ok,
                    accept_changed: t == TrustStatus::Changed && self.trust_ok,
                };
                self.preparing.push((p.clone(), e.clone()));
                self.worker.send(Cmd::Send {
                    entry: e,
                    decision,
                    path: p,
                });
                self.trust_ok = false;
                self.worker.send(Cmd::Directory);
                self.tab = Tab::Outbox;
            }
            if !self.preparing.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "{} gönderim başlatılıyor; yenisini hemen başlatabilirsiniz.",
                        self.preparing.len()
                    ))
                    .color(MUTED),
                );
            }
        });
    }

    // -------------------------------------------------------------- inbox

    fn sender_name(&self, t: &TransferView) -> String {
        if let Some(n) = self.meta.get(&t.transfer_id).and_then(|m| m.peer_name.clone()) {
            return n;
        }
        self.directory
            .iter()
            .find(|(e, _)| e.device_id == t.sender_device_id)
            .map(|(e, _)| format!("{} ({})", e.display_name, e.device_name))
            .unwrap_or_else(|| format!("cihaz {}", &t.sender_device_id.to_string()[..8]))
    }

    fn receive(&mut self, id: Uuid, dir: PathBuf, approvals: Vec<(Uuid, String)>) {
        let size = self
            .inbox
            .iter()
            .find(|t| t.transfer_id == id)
            .map_or(0, |t| t.size_bytes);
        self.receiving.insert(id, (0, size, Meter::default()));
        self.receive_result.remove(&id);
        self.worker.send(Cmd::Receive { id, dir, approvals });
    }

    fn inbox_screen(&mut self, ui: &mut Ui) {
        let journal_ids: Vec<Uuid> = self.journal.iter().map(|e| e.transfer_id).collect();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "Gelen");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary(ui, "Yenile", true) {
                        self.worker.send(Cmd::Refresh);
                    }
                });
            });
            let list: Vec<TransferView> = self
                .inbox
                .iter()
                .filter(|t| !journal_ids.contains(&t.transfer_id))
                .cloned()
                .collect();
            if list.is_empty() {
                empty_state(ui, "Bekleyen gelen aktarım yok.");
            }
            for t in list {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(self.sender_name(&t)).font(FontId::new(14.5, theme::bold())));
                        ui.label(
                            RichText::new(format!(
                                "{} · gönderildi {} · son gün {}",
                                logic::format_bytes(t.size_bytes),
                                logic::format_datetime(&t.created_at, self.offset),
                                logic::format_datetime(&t.expires_at, self.offset)
                            ))
                            .color(MUTED),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some((d, n, m)) = self.receiving.get(&t.transfer_id) {
                            ui.label(format!(
                                "{} · {}",
                                logic::format_percent(*d, *n),
                                logic::format_rate(m.rate)
                            ));
                            badge(ui, "İndiriliyor ve doğrulanıyor", Tone::Info);
                        } else if t.state == TransferState::Queued {
                            if secondary(ui, "Reddet", true) {
                                self.worker.send(Cmd::Reject(t.transfer_id));
                            }
                            if primary(ui, "Kabul et", true)
                                && let Some(dir) = rfd::FileDialog::new().set_title("Hedef klasör").pick_folder()
                            {
                                self.receive(t.transfer_id, dir, vec![]);
                            }
                        } else {
                            let (l, tone) = logic::state_label(t.state);
                            badge(ui, l, tone);
                        }
                    });
                });
                if let Some(r) = self.receive_result.get(&t.transfer_id) {
                    result_line(ui, r);
                }
            }
        });
        ui.add_space(10.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "Alınanlar");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self
                        .journal
                        .iter()
                        .any(|e| e.stage == guide_client::journal::Stage::Published)
                        && secondary(ui, "Teslim onayını yeniden gönder", true)
                    {
                        self.worker.send(Cmd::ResumeReceipts);
                    }
                });
            });
            if self.journal.is_empty() {
                empty_state(ui, "Henüz alınan dosya yok.");
            }
            let mut j = self.journal.clone();
            j.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
            for e in &j {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(e.file_name.clone().unwrap_or_else(|| "—".into()))
                                .font(FontId::new(14.5, theme::bold())),
                        );
                        let place = e.final_path.as_ref().unwrap_or(&e.dest_dir);
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {}",
                                logic::format_bytes(e.size_bytes),
                                place.display(),
                                logic::format_datetime(&e.updated_at, self.offset)
                            ))
                            .color(MUTED),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (l, t) = logic::journal_label(e);
                        badge(ui, l, t);
                    });
                });
                if let Some(r) = self.receive_result.get(&e.transfer_id) {
                    result_line(ui, r);
                }
            }
        });
    }

    // -------------------------------------------------------------- outbox

    fn outbox_screen(&mut self, ui: &mut Ui) {
        let mut ids: Vec<Uuid> = self.outbox.iter().map(|t| t.transfer_id).collect();
        for id in self.outs.keys() {
            if !ids.contains(id) {
                ids.insert(0, *id);
            }
        }
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, "Giden");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary(ui, "Yenile", true) {
                        self.worker.send(Cmd::Refresh);
                    }
                });
            });
            if ids.is_empty() && self.preparing.is_empty() {
                empty_state(ui, "Giden aktarım yok.");
            }
            for (p, e) in &self.preparing {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(path_name(p)).font(FontId::new(14.5, theme::bold())));
                    ui.label(RichText::new(format!("Alıcı {}", e.display_name)).color(MUTED));
                    badge(ui, "Hazırlanıyor", Tone::Info);
                });
            }
            for id in ids {
                let view = self.outbox.iter().find(|t| t.transfer_id == id).cloned();
                ui.separator();
                self.out_line(ui, id, view);
            }
        });
    }

    fn out_line(&mut self, ui: &mut Ui, id: Uuid, view: Option<TransferView>) {
        let row = self.outs.get(&id);
        let state = row.and_then(|r| r.state).or(view.as_ref().map(|v| v.state));
        let route = view
            .as_ref()
            .map(|v| v.route)
            .or(row.map(|r| r.route))
            .unwrap_or(Route::None);
        let note = row
            .and_then(|r| r.route_note.clone())
            .or_else(|| {
                view.as_ref()
                    .filter(|v| v.route == Route::Tcp)
                    .and_then(|v| v.reason.as_deref())
                    .and_then(logic::fallback_label)
                    .map(|l| format!("geçiş nedeni: {l}"))
            })
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        let meta = self.meta.get(&id);
        let name = row
            .map(|r| r.file_name.clone())
            .filter(|n| n != "—")
            .or_else(|| meta.map(|m| m.file_name.clone()))
            .unwrap_or_else(|| format!("Aktarım {}", &id.to_string()[..8]));
        let rcpt = row
            .and_then(|r| r.recipient.as_ref().map(|e| e.display_name.clone()))
            .or_else(|| meta.and_then(|m| m.peer_name.clone()))
            .or_else(|| {
                view.as_ref().and_then(|v| {
                    self.directory
                        .iter()
                        .find(|(e, _)| e.device_id == v.recipient_device_id)
                        .map(|(e, _)| e.display_name.clone())
                })
            })
            .unwrap_or_else(|| "—".into());
        let local_err = row.and_then(|r| r.local_err.clone());
        let resend_path = row.and_then(|r| r.path.clone());
        let size = view
            .as_ref()
            .map(|v| v.size_bytes)
            .or(row.map(|r| r.total))
            .unwrap_or(0);
        let since = row
            .map(|r| format!("son değişim {} önce", logic::format_duration(r.changed.elapsed())))
            .or_else(|| {
                view.as_ref()
                    .map(|v| format!("oluşturuldu {}", logic::format_datetime(&v.created_at, self.offset)))
            })
            .unwrap_or_default();
        ui.horizontal(|ui| {
            if let Some(i) = logic::route_icon(route) {
                assets::show_icon(ui, i, 20.0);
            }
            ui.vertical(|ui| {
                ui.label(RichText::new(&name).font(FontId::new(14.5, theme::bold())));
                ui.label(
                    RichText::new(format!(
                        "Alıcı {rcpt} · {} · rota: {}{note} · {since}",
                        logic::format_bytes(size),
                        logic::route_label(route)
                    ))
                    .color(MUTED),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let action = state
                    .map(|s| logic::out_action(s, local_err.as_ref().map(|e| e.retryable)))
                    .unwrap_or(OutAction::Cancel);
                match action {
                    OutAction::Cancel => {
                        if secondary(ui, "İptal et", true) {
                            self.worker.send(Cmd::Cancel(id));
                        }
                    }
                    OutAction::Resume => {
                        if primary(ui, "Devam et", true) {
                            if let Some(r) = self.outs.get_mut(&id) {
                                r.local_err = None;
                            }
                            self.worker.send(Cmd::Resume(id));
                        }
                    }
                    OutAction::Resend => {
                        let path = resend_path.clone();
                        if secondary(ui, "Yeni gönderim", path.is_some())
                            && let Some(p) = path
                        {
                            self.tab = Tab::Send;
                            self.take_file(p);
                        }
                    }
                    OutAction::None => {}
                }
                if let Some(s) = state {
                    let (l, t) = logic::state_label(s);
                    badge(ui, l, t);
                    ui.label(RichText::new(logic::phase_label(s)).color(MUTED).size(12.0));
                }
            });
        });
        if let Some(r) = self.outs.get(&id) {
            let active =
                r.total > 0 && r.done < r.total && state.is_none_or(|s| !s.is_terminal() && s != TransferState::Queued);
            if active {
                let frac = r.done as f32 / r.total as f32;
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_height(6.0)
                        .fill(STEEL)
                        .corner_radius(CornerRadius::ZERO),
                );
                let eta = if r.meter.rate > 0.0 {
                    logic::format_duration(std::time::Duration::from_secs_f64(
                        (r.total - r.done) as f64 / r.meter.rate,
                    ))
                } else {
                    "hesaplanıyor".into()
                };
                ui.label(
                    RichText::new(format!(
                        "{} · {} / {} · {} · kalan {}",
                        r.stage,
                        logic::format_bytes(r.done),
                        logic::format_bytes(r.total),
                        logic::format_rate(r.meter.rate),
                        eta
                    ))
                    .color(MUTED)
                    .size(12.5),
                );
            }
        }
        if let Some(e) = &local_err {
            result_line(ui, &Err(e.clone()));
        }
    }

    // -------------------------------------------------------------- settings

    fn settings_screen(&mut self, ui: &mut Ui) {
        let Some((me, info)) = &self.me else { return };
        let (me, info) = (
            me.clone(),
            (
                info.profile.clone(),
                info.profile_dir.clone(),
                info.tmp_dir.clone(),
                info.tmp_bytes,
                info.edge.clone(),
                info.keystore,
                info.device_id,
                info.fingerprint.clone(),
            ),
        );
        card(ui, |ui| {
            section_title(ui, "Cihaz");
            kv(
                ui,
                "Cihaz kimliği",
                info.6.map(|d| d.to_string()).unwrap_or_else(|| "—".into()),
            );
            kv(
                ui,
                "Cihaz parmak izi",
                info.7
                    .as_deref()
                    .map(logic::group_fingerprint)
                    .unwrap_or_else(|| "—".into()),
            );
            kv(ui, "Anahtar deposu", info.5);
            kv(ui, "Profil", format!("{} ({})", info.0, info.1.display()));
        });
        ui.add_space(10.0);
        card(ui, |ui| {
            section_title(ui, "Oturum");
            kv(ui, "Kullanıcı", format!("{} ({})", me.display_name, me.username));
            kv(
                ui,
                "Cihaz durumu",
                me.device_status.clone().unwrap_or_else(|| "—".into()),
            );
            kv(ui, "Kurum adresi", info.4.clone());
            if secondary(ui, "Çıkış yap", true) {
                self.worker.send(Cmd::Logout);
            }
        });
        ui.add_space(10.0);
        card(ui, |ui| {
            section_title(ui, "Gizlilik");
            let setting = me.read_receipts;
            let org = setting.is_some_and(|s| s.organization_enabled);
            let mut on = setting.is_some_and(|s| s.enabled);
            let response = ui.add_enabled(org, egui::Checkbox::new(&mut on, "Okundu bilgisi"));
            if response.changed() {
                self.worker.send(Cmd::SetReadReceipts(on));
            }
            let note = if setting.is_none() {
                "Bu edge sürümü okundu bilgisini desteklemiyor."
            } else if !org {
                "Kurumunuz kapattı."
            } else {
                "Kapatırsanız siz de başkalarının okundu bilgisini görmezsiniz. Ayar tüm sohbetlere uygulanır."
            };
            ui.label(RichText::new(note).color(MUTED).size(12.5));
        });
        ui.add_space(10.0);
        card(ui, |ui| {
            section_title(ui, "Bağlantı sağlığı");
            match &self.health {
                None => kv(ui, "Edge", "Ölçülmedi"),
                Some(Ok(s)) => {
                    ui.horizontal(|ui| badge(ui, s, Tone::Ok));
                }
                Some(Err(e)) => {
                    ui.horizontal(|ui| badge(ui, "Ulaşılamıyor", Tone::Err));
                    ui.label(&e.suggestion);
                }
            }
            kv(ui, "Canlı bildirim", self.live_state().1);
            if secondary(ui, "Yeniden ölç", true) {
                self.worker.send(Cmd::Health);
            }
        });
        ui.add_space(10.0);
        card(ui, |ui| {
            section_title(ui, "Yerel geçici alan ve sürüm");
            kv(
                ui,
                "Geçici alan",
                format!("{} · {}", info.2.display(), logic::format_bytes(info.3)),
            );
            kv(ui, "Tamamlanmamış yerel iş", logic::group_int(self.unfinished() as u64));
            kv(ui, "Sürüm", format!("GUIDE masaüstü {}", env!("CARGO_PKG_VERSION")));
        });
    }
}

fn result_line(ui: &mut Ui, r: &Result<String, UiError>) {
    match r {
        Ok(s) => {
            let t = if s.contains("alınamadı") {
                Tone::Warn
            } else {
                Tone::Ok
            };
            ui.label(RichText::new(s).color(theme::tone(t).0));
        }
        Err(e) => {
            let t = if e.code == "RECEIPT_PENDING" {
                Tone::Warn
            } else {
                Tone::Err
            };
            ui.label(RichText::new(e.text()).color(theme::tone(t).0));
            if !e.note.is_empty() {
                ui.label(RichText::new(&e.note).color(MUTED));
            }
        }
    }
}

// ------------------------------------------------------------------ messages

impl App {
    fn my_user(&self) -> Option<Uuid> {
        self.me.as_ref().map(|(m, _)| m.user_id)
    }

    /// Other users from the directory (one row per user, not per device).
    fn people(&self) -> Vec<(Uuid, String)> {
        let me = self.my_user();
        let mut v: Vec<(Uuid, String)> = self
            .directory
            .iter()
            .filter(|(e, _)| Some(e.user_id) != me)
            .map(|(e, _)| (e.user_id, e.display_name.clone()))
            .collect();
        v.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        v.dedup_by_key(|x| x.0);
        v
    }

    fn chat_title(&self, v: &ConversationView) -> String {
        if let Some(t) = &v.title {
            return t.clone();
        }
        let me = self.my_user();
        let others: Vec<String> = v
            .members
            .iter()
            .filter(|m| Some(m.user_id) != me)
            .map(|m| m.display_name.clone())
            .collect();
        if others.is_empty() {
            "Yalnız siz".into()
        } else {
            others.join(", ")
        }
    }

    fn member_name(&self, user: Uuid) -> String {
        if Some(user) == self.my_user() {
            return "Siz".into();
        }
        self.chat
            .view
            .as_ref()
            .and_then(|v| v.members.iter().find(|m| m.user_id == user))
            .map(|m| m.display_name.clone())
            .unwrap_or_else(|| "Eski üye".into())
    }

    fn messages_screen(&mut self, ui: &mut Ui) {
        if !self.chat.loaded && self.chat.offline.is_none() {
            self.chat.loaded = true;
            self.worker.send(Cmd::Chats);
        }
        if let Some(reason) = self.chat.offline.clone() {
            let (fg, bg) = theme::tone(Tone::Warn);
            Frame::new()
                .fill(bg)
                .stroke(Stroke::new(1.0, fg.gamma_multiply(0.4)))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("Bağlantı yok")
                            .color(fg)
                            .font(FontId::new(14.0, theme::bold())),
                    );
                    ui.label(RichText::new(reason).color(fg));
                });
            ui.add_space(10.0);
        }
        let h = ui.available_height();
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(300.0, h), Layout::top_down(Align::Min), |ui| {
                if let Some(a) = assets::get() {
                    let rect = egui::Rect::from_min_size(ui.max_rect().min, Vec2::new(300.0, h));
                    assets::paint_tiled(
                        ui,
                        &a.yan_panel,
                        rect,
                        Vec2::new(300.0, 300.0 * 952.0 / 320.0),
                        Color32::WHITE,
                    );
                }
                egui::ScrollArea::vertical()
                    .id_salt("chat-list")
                    .show(ui, |ui| self.chat_list(ui));
            });
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(), h), Layout::top_down(Align::Min), |ui| {
                self.chat_pane(ui)
            });
        });
    }

    fn chat_list(&mut self, ui: &mut Ui) {
        let online = self.chat.offline.is_none();
        card(ui, |ui| {
            section_title(ui, "Konuşmalar");
            if online {
                ui.horizontal(|ui| {
                    if secondary(ui, "Kişisel mesaj", true) {
                        self.chat.new_chat = NewChat::Direct;
                        self.chat.picked.clear();
                        self.worker.send(Cmd::Directory);
                    }
                    if secondary(ui, "Grup oluştur", true) {
                        self.chat.new_chat = NewChat::Group;
                        self.chat.picked.clear();
                        self.worker.send(Cmd::Directory);
                    }
                });
            }
            ui.add_space(6.0);
            if self.chat.list.is_empty() {
                let t = if online {
                    "Henüz konuşma yok. Kişisel mesaj veya grup başlatın."
                } else {
                    "Bu cihazda kayıtlı konuşma yok."
                };
                empty_state(ui, t);
            }
            let list = self.chat.list.clone();
            for c in &list {
                let id = c.view.conversation_id;
                let sel = self.chat.selected == Some(id);
                let resp = Frame::new()
                    .fill(if sel { theme::tone(Tone::Info).1 } else { SURFACE })
                    .stroke(Stroke::new(1.0, if sel { STEEL } else { LINE }))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let kind = if c.view.kind == ConversationKind::Group {
                                "Grup"
                            } else {
                                "Kişisel"
                            };
                            ui.label(RichText::new(self.chat_title(&c.view)).font(FontId::new(14.0, theme::bold())));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if c.unread > 0 {
                                    badge(ui, &format!("{} yeni", c.unread), Tone::Info);
                                } else {
                                    ui.label(RichText::new(kind).color(MUTED).size(12.0));
                                }
                            });
                        });
                        let last = c.last_text.clone().unwrap_or_else(|| "Mesaj yok".into());
                        let short: String = last.chars().take(48).collect();
                        ui.label(
                            RichText::new(if short.len() < last.len() {
                                format!("{short}…")
                            } else {
                                short
                            })
                            .color(MUTED)
                            .size(12.5),
                        );
                    });
                if resp.response.interact(egui::Sense::click()).clicked() {
                    self.chat.selected = Some(id);
                    self.chat.view = Some(c.view.clone());
                    self.chat.messages.clear();
                    self.chat.reply_to = None;
                    self.chat.manage = false;
                    self.chat.new_chat = NewChat::None;
                    self.chat.post_err = None;
                    self.worker.send(Cmd::OpenChat(id));
                }
            }
        });
    }

    fn chat_pane(&mut self, ui: &mut Ui) {
        if self.chat.new_chat != NewChat::None {
            return self.new_chat_form(ui);
        }
        let Some(view) = self.chat.view.clone() else {
            card(ui, |ui| {
                section_title(ui, "Mesajlar");
                ui.label(RichText::new("Soldan bir konuşma seçin. Mesajlar uçtan uca şifrelidir: edge içerik, yanıt ve dosya referanslarını göremez.").color(MUTED));
            });
            return;
        };
        let online = self.chat.offline.is_none();
        let me = self.my_user();
        let owner = view.kind == ConversationKind::Group
            && view
                .members
                .iter()
                .any(|m| Some(m.user_id) == me && m.role == MemberRole::Owner);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section_title(ui, &self.chat_title(&view));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if view.kind == ConversationKind::Group && online {
                        if secondary(ui, "Gruptan ayrıl", true) {
                            self.worker.send(Cmd::Leave(view.conversation_id));
                        }
                        if secondary(ui, if self.chat.manage { "Üyeleri gizle" } else { "Üyeler" }, true) {
                            self.chat.manage = !self.chat.manage;
                            self.worker.send(Cmd::Directory);
                        }
                    }
                });
            });
            ui.label(
                RichText::new(format!(
                    "{} üye · {}",
                    view.members.len(),
                    if view.kind == ConversationKind::Group {
                        "grup"
                    } else {
                        "kişisel"
                    }
                ))
                .color(MUTED)
                .size(12.5),
            );
            if self.chat.manage {
                ui.separator();
                self.members_panel(ui, &view, owner);
            }
        });
        ui.add_space(8.0);
        let compose_h = if online { 150.0 } else { 0.0 };
        let list_h = (ui.available_height() - compose_h).max(120.0);
        let now = time::OffsetDateTime::now_utc();
        card(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("chat-msgs")
                .max_height(list_h - 40.0)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if self.chat.messages.is_empty() {
                        empty_state(ui, "Bu konuşmada mesaj yok.");
                    }
                    // Taken out for the frame, not cloned: the rows need `&mut self`.
                    let msgs = std::mem::take(&mut self.chat.messages);
                    let by_id: HashMap<Uuid, &StoredMessage> = msgs.iter().map(|m| (m.message_id, m)).collect();
                    for m in &msgs {
                        self.message_row(ui, m, &by_id, now, online);
                    }
                    self.chat.messages = msgs;
                });
        });
        if online {
            ui.add_space(8.0);
            self.compose(ui, view.conversation_id);
        }
    }

    fn message_row(
        &mut self,
        ui: &mut Ui,
        m: &StoredMessage,
        by_id: &HashMap<Uuid, &StoredMessage>,
        now: time::OffsetDateTime,
        online: bool,
    ) {
        let fill = if m.outgoing { theme::tone(Tone::Info).1 } else { SURFACE };
        Frame::new()
            .fill(fill)
            .stroke(Stroke::new(1.0, LINE))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(self.member_name(m.sender_user_id))
                            .font(FontId::new(13.5, theme::bold()))
                            .color(INK),
                    );
                    ui.label(
                        RichText::new(logic::format_message_time(&m.received_at, self.offset, now))
                            .color(MUTED)
                            .size(12.0),
                    );
                    match m.sender_trust {
                        SenderTrust::Known => {}
                        SenderTrust::New => badge(ui, "Parmak izi onaylanmadı", Tone::Warn),
                        SenderTrust::Changed => badge(ui, "Gönderen anahtarı değişti", Tone::Err),
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if online && ui.small_button("Yanıtla").clicked() {
                            self.chat.reply_to = Some(m.message_id);
                        }
                        if m.outgoing {
                            let (icon, l, t) = logic::message_status(m);
                            badge_icon(ui, Some(icon), &l, t);
                        }
                    });
                });
                if let Some(r) = m.reply_to {
                    let quoted = by_id
                        .get(&r)
                        .map(|x| {
                            format!(
                                "{}: {}",
                                self.member_name(x.sender_user_id),
                                x.text.chars().take(80).collect::<String>()
                            )
                        })
                        .unwrap_or_else(|| "Yanıtlanan mesaj bu cihazda yok".into());
                    ui.label(RichText::new(format!("↪ {quoted}")).color(MUTED).size(12.5));
                }
                ui.label(RichText::new(&m.text).color(theme::TEXT));
                for t in &m.transfer_ids {
                    let txt = match self.meta.get(t) {
                        Some(meta) => format!(
                            "Dosya: {} ({})",
                            meta.file_name,
                            if m.outgoing { "gönderildi" } else { "Gelen sekmesinde" }
                        ),
                        None if m.outgoing => format!("Dosya aktarımı {}", &t.to_string()[..8]),
                        None => {
                            let mine = self.inbox.iter().any(|x| x.transfer_id == *t);
                            if mine {
                                "Dosya: Gelen sekmesinde kabul bekliyor".into()
                            } else {
                                format!("Dosya aktarımı {} (başka cihazınıza)", &t.to_string()[..8])
                            }
                        }
                    };
                    ui.label(RichText::new(txt).color(STEEL).size(12.5));
                }
            });
        ui.add_space(4.0);
    }

    fn compose(&mut self, ui: &mut Ui, conv: Uuid) {
        let dropped: Vec<PathBuf> = ui
            .ctx()
            .input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        if let Some(p) = dropped.into_iter().next() {
            self.attach_file(p);
        }
        card(ui, |ui| {
            if let Some(r) = self.chat.reply_to {
                ui.horizontal(|ui| {
                    let q = self
                        .chat
                        .messages
                        .iter()
                        .find(|m| m.message_id == r)
                        .map(|m| m.text.chars().take(60).collect::<String>())
                        .unwrap_or_default();
                    ui.label(RichText::new(format!("Yanıt: {q}")).color(MUTED));
                    if ui.small_button("Vazgeç").clicked() {
                        self.chat.reply_to = None;
                    }
                });
            }
            Frame::new()
                .fill(SURFACE)
                .stroke(Stroke::new(1.0, theme::LINE_STRONG))
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.chat.compose)
                            .hint_text("Mesaj yazın")
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .frame(egui::Frame::NONE)
                            .margin(Margin::symmetric(8, 6)),
                    );
                });
            if let Some(e) = &self.chat.attach_err {
                ui.label(RichText::new(e).color(theme::tone(Tone::Err).0));
            }
            if let Some(e) = &self.chat.post_err {
                result_line(ui, &Err(e.clone()));
            }
            ui.horizontal(|ui| {
                let has_text = !self.chat.compose.trim().is_empty();
                let ready = (has_text || self.chat.attach.is_some()) && !self.chat.posting;
                if primary(
                    ui,
                    if self.chat.attach.is_some() {
                        "Dosyayla gönder"
                    } else {
                        "Gönder"
                    },
                    ready,
                ) {
                    let msg = Outgoing {
                        conv,
                        text: self.chat.compose.trim().to_owned(),
                        reply_to: self.chat.reply_to,
                        file: self.chat.attach.as_ref().map(|a| a.0.clone()),
                        approvals: vec![],
                    };
                    self.chat.posting = true;
                    self.chat.post_err = None;
                    self.worker.send(Cmd::Post(msg));
                }
                if secondary(ui, "Dosya ekle…", !self.chat.posting)
                    && let Some(p) = rfd::FileDialog::new().pick_file()
                {
                    self.attach_file(p);
                }
                if let Some((p, n)) = self.chat.attach.clone() {
                    ui.label(RichText::new(format!("{} · {}", path_name(&p), logic::format_bytes(n))).color(INK));
                    if ui.small_button("Kaldır").clicked() {
                        self.chat.attach = None;
                    }
                }
                if self.chat.posting {
                    ui.label(RichText::new("Şifreleniyor ve gönderiliyor…").color(MUTED));
                }
            });
            if self.chat.attach.is_some() {
                ui.label(RichText::new("Dosya, konuşmadaki her alıcı cihaza ayrı ayrı şifrelenip aktarılır (Giden sekmesinde izlenir).").color(MUTED).size(12.0));
            }
        });
    }

    fn attach_file(&mut self, p: PathBuf) {
        match logic::validate_source(&p) {
            Ok(n) => {
                self.chat.attach = Some((p, n));
                self.chat.attach_err = None;
            }
            Err(e) => {
                self.chat.attach = None;
                self.chat.attach_err = Some(format!("{}: {e}", path_name(&p)));
            }
        }
    }

    fn members_panel(&mut self, ui: &mut Ui, view: &ConversationView, owner: bool) {
        let me = self.my_user();
        for m in &view.members {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&m.display_name).color(INK));
                if m.role == MemberRole::Owner {
                    badge(ui, "Sahip", Tone::Info);
                }
                if owner && Some(m.user_id) != me {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary(ui, "Çıkar", true) {
                            self.worker.send(Cmd::UpdateMembers {
                                conv: view.conversation_id,
                                add: vec![],
                                remove: vec![m.user_id],
                            });
                        }
                    });
                }
            });
        }
        if owner {
            let candidates: Vec<(Uuid, String)> = self
                .people()
                .into_iter()
                .filter(|(u, _)| !view.members.iter().any(|m| m.user_id == *u))
                .collect();
            if candidates.is_empty() {
                ui.label(RichText::new("Eklenebilecek başka kullanıcı yok.").color(MUTED));
            } else {
                label_small(ui, "Üye ekle");
                ui.horizontal_wrapped(|ui| {
                    for (u, n) in candidates {
                        if secondary(ui, &format!("+ {n}"), true) {
                            self.worker.send(Cmd::UpdateMembers {
                                conv: view.conversation_id,
                                add: vec![u],
                                remove: vec![],
                            });
                        }
                    }
                });
            }
            ui.label(
                RichText::new("Üyelik değişince sonraki mesajlar yalnız güncel üyelerin cihazlarına şifrelenir.")
                    .color(MUTED)
                    .size(12.0),
            );
        }
    }

    fn new_chat_form(&mut self, ui: &mut Ui) {
        let group = self.chat.new_chat == NewChat::Group;
        let people = self.people();
        card(ui, |ui| {
            section_title(ui, if group { "Yeni grup" } else { "Yeni kişisel mesaj" });
            if group {
                text_field(ui, "Grup adı", &mut self.chat.group_title, false, "ör. Bütçe ekibi");
                ui.add_space(6.0);
                label_small(ui, "Üyeler");
            }
            if people.is_empty() {
                ui.label(RichText::new("Dizinde başka kullanıcı yok.").color(MUTED));
            }
            for (u, n) in &people {
                if group {
                    let mut on = self.chat.picked.contains(u);
                    if ui.checkbox(&mut on, n).changed() {
                        if on {
                            self.chat.picked.insert(*u);
                        } else {
                            self.chat.picked.remove(u);
                        }
                    }
                } else if secondary(ui, n, true) {
                    self.worker.send(Cmd::NewDirect(*u));
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if group {
                    let title_ok = !self.chat.group_title.trim().is_empty()
                        && self.chat.group_title.chars().count() <= guide_contracts::MAX_GROUP_TITLE_CHARS;
                    let ok = title_ok
                        && !self.chat.picked.is_empty()
                        && self.chat.picked.len() < guide_contracts::MAX_GROUP_MEMBERS;
                    if primary(ui, "Grubu oluştur", ok) {
                        self.worker.send(Cmd::NewGroup {
                            title: self.chat.group_title.trim().to_owned(),
                            members: self.chat.picked.iter().copied().collect(),
                        });
                    }
                }
                if secondary(ui, "Vazgeç", true) {
                    self.chat.new_chat = NewChat::None;
                }
            });
        });
    }

    #[allow(deprecated)]
    fn trust_modal(&mut self, ctx: &egui::Context) {
        let Some(TrustAsk {
            then,
            pending,
            confirmed: ok,
        }) = self.trust.first_mut()
        else {
            return;
        };
        let (why, yes, no) = match then {
            TrustFor::Post(_) => (
                "Mesaj bu konuşmadaki her cihaza ayrı şifrelenir. Aşağıdaki cihazlar yeni veya anahtarı değişmiş. Her parmak izini sahibiyle ayrı bir kanaldan (telefon, yüz yüze) karşılaştırın.",
                "Onayla ve gönder",
                "Gönderme",
            ),
            TrustFor::Receive { .. } => (
                "Bu dosyayı gönderen cihazın anahtarı, daha önce onayladığınızdan farklı. Dosya henüz indirilmedi. Yeni parmak izini gönderenle ayrı bir kanaldan (telefon, yüz yüze) karşılaştırın.",
                "Onayla ve al",
                "Alma",
            ),
        };
        let (mut close, mut accept) = (false, false);
        egui::Modal::new(egui::Id::new("chat-trust")).show(ctx, |ui| {
            ui.set_width(520.0);
            section_title(ui, "Cihaz parmak izi onayı");
            ui.label(why);
            for p in pending.iter() {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{} · {}", p.entry.display_name, p.entry.device_name))
                            .font(FontId::new(14.0, theme::bold())),
                    );
                    match p.status {
                        TrustStatus::Changed => badge(ui, "Anahtar değişti", Tone::Err),
                        _ => badge(ui, "Yeni cihaz", Tone::Warn),
                    }
                });
                ui.horizontal(|ui| {
                    assets::show_icon(ui, "fingerprint", 18.0);
                    ui.label(
                        RichText::new(logic::group_fingerprint(&p.entry.fingerprint))
                            .font(FontId::monospace(13.0))
                            .color(INK),
                    );
                });
                if let Some(old) = &p.stored {
                    ui.label(
                        RichText::new(format!("Önceki: {}", logic::group_fingerprint(old)))
                            .font(FontId::monospace(12.0))
                            .color(MUTED),
                    );
                }
            }
            ui.separator();
            ui.checkbox(ok, "Bu parmak izlerinin hepsini ayrı kanaldan doğruladım.");
            ui.horizontal(|ui| {
                accept = primary(ui, yes, *ok);
                close = secondary(ui, no, true);
            });
        });
        if accept || close {
            let ask = self.trust.remove(0);
            if accept {
                self.confirm_trust(ask);
            }
        }
    }

    /// Continue what the prompt interrupted, with exactly the fingerprints that were on screen.
    fn confirm_trust(&mut self, ask: TrustAsk) {
        let approved = ask
            .pending
            .into_iter()
            .map(|p| (p.entry.device_id, p.entry.fingerprint));
        match ask.then {
            TrustFor::Post(mut m) => {
                m.approvals.extend(approved);
                self.chat.posting = true;
                self.worker.send(Cmd::Post(m));
            }
            TrustFor::Receive { id, dir } => self.receive(id, dir, approved.collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

    fn app() -> (App, UnboundedReceiver<Cmd>) {
        let (tx, cmds) = unbounded_channel();
        let (_, rx) = std::sync::mpsc::channel();
        let app = App::with_worker(Worker { tx }, rx, "test".into(), time::UtcOffset::UTC);
        (app, cmds)
    }

    #[test]
    fn logout_leaves_nothing_of_the_previous_user() {
        let (mut a, _cmds) = app();
        let id = Uuid::new_v4();
        let view: TransferView = serde_json::from_value(serde_json::json!({
            "transferId": id, "senderUserId": id, "senderDeviceId": id, "senderKeyVersion": 1,
            "recipientUserId": id, "recipientDeviceId": id, "recipientKeyVersion": 1,
            "sizeBytes": 1, "chunkCount": 1, "state": "QUEUED", "route": "NONE", "version": 1,
            "createdAt": "2026-12-22T10:00:00Z", "expiresAt": "2026-12-23T10:00:00Z", "reason": null
        }))
        .unwrap();
        a.handle(Evt::Lists {
            inbox: vec![view.clone()],
            outbox: vec![view],
            journal: vec![],
        });
        a.handle(Evt::Health(Ok("iyi".into())));
        a.handle(Evt::ReceiveFailed {
            id,
            err: UiError::msg("x"),
        });
        a.receiving.insert(id, (0, 1, Meter::default()));
        a.out_row(id);
        a.file = Some(("gizli.pdf".into(), 1));
        a.handle(Evt::LoggedOut);
        assert!(a.inbox.is_empty() && a.outbox.is_empty() && a.outs.is_empty());
        assert!(a.receiving.is_empty() && a.receive_result.is_empty());
        assert!(a.health.is_none() && a.file.is_none());
        assert_eq!(a.unfinished(), 0);
    }

    #[test]
    fn a_changed_sender_key_asks_before_the_file_is_received() {
        let (mut a, mut cmds) = app();
        let (id, device) = (Uuid::new_v4(), Uuid::new_v4());
        let ask = |a: &mut App| {
            a.handle(Evt::SenderChanged {
                id,
                dir: "indirilenler".into(),
                pending: PendingTrust {
                    entry: DirectoryEntry {
                        user_id: id,
                        display_name: "Ayşe".into(),
                        device_id: device,
                        device_name: "Mac".into(),
                        key_version: 1,
                        sign_public_key: String::new(),
                        wrap_public_key: String::new(),
                        fingerprint: "yeni".into(),
                    },
                    status: TrustStatus::Changed,
                    stored: Some("eski".into()),
                    stored_name: None,
                    known_devices_of_user: 0,
                    new_member: false,
                },
                err: UiError::msg("parmak izi değişti"),
            });
        };
        a.receiving.insert(id, (0, 1, Meter::default()));
        ask(&mut a);
        assert!(a.receiving.is_empty() && matches!(a.receive_result.get(&id), Some(Err(_))));
        assert!(cmds.try_recv().is_err(), "nothing continues without the user");
        let ask_open = a.trust.remove(0);
        a.confirm_trust(ask_open);
        let Ok(Cmd::Receive { id: got, approvals, .. }) = cmds.try_recv() else {
            panic!("alım sürmedi")
        };
        assert_eq!((got, approvals), (id, vec![(device, "yeni".to_owned())]));
        ask(&mut a);
        a.handle(Evt::LoggedOut);
        assert!(a.trust.is_empty());
    }

    #[test]
    fn a_partly_shared_file_names_the_missed_devices() {
        let (mut a, _cmds) = app();
        a.chat.posting = true;
        a.handle(Evt::Posted {
            conv: Uuid::new_v4(),
            missed: Some("Ayşe (Telefon)".into()),
        });
        assert!(!a.chat.posting);
        assert!(a.banner.is_some_and(|(_, _, note)| note.contains("Ayşe (Telefon)")));
    }

    #[test]
    fn a_finished_watch_is_not_shown_as_reconnecting() {
        let (mut a, _cmds) = app();
        a.handle(Evt::Progress(Progress::Reconnecting {
            attempt: 1,
            delay_ms: 1000,
        }));
        assert_eq!(a.live_state().1, "Yeniden bağlanıyor");
        a.handle(Evt::WatchEnded(Some(UiError::msg("x"))));
        assert_eq!(a.live_state().1, "Bağlantı sona erdi");
        a.handle(Evt::LoggedOut);
        assert!(!a.session_ended);
    }

    #[test]
    fn a_rejected_enrollment_can_start_again() {
        let (mut a, _cmds) = app();
        a.handle(Evt::Enrolled {
            fingerprint: Some("eski".into()),
        });
        a.handle(Evt::Rejected);
        assert!(a.wiz.rejected);
        a.restart_enrollment();
        assert!(a.step == Some(Step::Enroll) && !a.wiz.rejected && !a.wiz.awaiting);
        assert!(a.wiz.device_fp.is_none());
    }

    #[test]
    fn a_failed_receive_shows_the_suggestion_not_the_code() {
        let (mut a, _cmds) = app();
        let id = Uuid::new_v4();
        a.handle(Evt::Progress(Progress::ReceiveFailed {
            transfer_id: id,
            code: "VERIFY_FAILED".into(),
            suggestion: "Göndericiden yeni gönderim isteyin.",
        }));
        let Some(Err(e)) = a.receive_result.get(&id) else {
            panic!("sonuç yok")
        };
        assert_eq!(e.text(), "Göndericiden yeni gönderim isteyin.");
        assert!(e.note.is_empty());
    }
}
