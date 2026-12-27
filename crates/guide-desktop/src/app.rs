//! egui screens. No network, key or crypto work here: everything goes through `Worker`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::Instant;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, Response, RichText, Role, Stroke, Ui, Vec2,
    WidgetInfo,
};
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
use crate::logic::{self, OutAction, Tone, TrustCase, UiError, tr_upper};
use crate::theme::{self, INK, LINE, MUTED, NIGHT, STEEL, SURFACE};
use crate::worker::{Cmd, Evt, Info, Outgoing, Step, Worker};

/// Messages drawn at first, and added by "Öncekileri göster".
const MESSAGE_PAGE: usize = 200;
/// Rows drawn of a list of people or devices; the search narrows it down.
const PICK_ROWS: usize = 100;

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
    /// Each device with its tick. What contradicts an earlier approval is ticked one by one.
    pending: Vec<(PendingTrust, bool)>,
    /// The one tick for all devices that are only new.
    rest: bool,
}

impl TrustAsk {
    fn new(then: TrustFor, pending: Vec<PendingTrust>) -> Self {
        Self {
            then,
            pending: pending.into_iter().map(|p| (p, false)).collect(),
            rest: false,
        }
    }
    fn alarming(&self) -> bool {
        self.pending.iter().any(|(p, _)| TrustCase::of(p).alarming())
    }
    fn ready(&self) -> bool {
        self.pending
            .iter()
            .all(|(p, ok)| if TrustCase::of(p).alarming() { *ok } else { self.rest })
    }
}

/// A step that cannot be taken back, waiting for the user's word.
#[derive(Clone)]
enum Ask {
    Leave { conv: Uuid, title: String },
    Reject { id: Uuid, from: String },
    Reenroll,
    Logout { wipe: bool, forget_devices: bool },
    Wipe { forget_devices: bool },
}

/// What is being written in one chat. Only in memory; gone at logout.
#[derive(Default)]
struct Draft {
    text: String,
    reply_to: Option<Uuid>,
    attach: Option<(PathBuf, u64)>,
    attach_err: Option<String>,
    post_err: Option<UiError>,
}

/// Messages tab state.
struct Chat {
    list: Vec<ChatSummary>,
    selected: Option<Uuid>,
    view: Option<ConversationView>,
    messages: Vec<StoredMessage>,
    /// Place of each message in `messages`.
    index: HashMap<Uuid, usize>,
    /// How many of the last messages are drawn.
    shown: usize,
    /// Distance to the end that stays on screen while older messages are added above.
    keep_from_end: Option<f32>,
    /// Scroll position for the next frame.
    scroll_to: Option<f32>,
    drafts: HashMap<Uuid, Draft>,
    /// The message on its way, per chat.
    posting: HashMap<Uuid, Outgoing>,
    new_chat: NewChat,
    group_title: String,
    picked: std::collections::BTreeSet<Uuid>,
    find_person: String,
    find_member: String,
    manage: bool,
    /// Messages that are not shown: (refused, from a newer version), and what the user has seen of it.
    hidden: (usize, usize),
    hidden_seen: (usize, usize),
    /// Set when showing only the local copy without an edge session.
    offline: Option<String>,
    loaded: bool,
}

impl Default for Chat {
    fn default() -> Self {
        Self {
            list: vec![],
            selected: None,
            view: None,
            messages: vec![],
            index: HashMap::new(),
            shown: MESSAGE_PAGE,
            keep_from_end: None,
            scroll_to: None,
            drafts: HashMap::new(),
            posting: HashMap::new(),
            new_chat: NewChat::None,
            group_title: String::new(),
            picked: Default::default(),
            find_person: String::new(),
            find_member: String::new(),
            manage: false,
            hidden: (0, 0),
            hidden_seen: (0, 0),
            offline: None,
            loaded: false,
        }
    }
}

impl Chat {
    fn set_messages(&mut self, messages: Vec<StoredMessage>) {
        self.index = messages.iter().enumerate().map(|(i, m)| (m.message_id, i)).collect();
        self.messages = messages;
    }
    /// Another chat (or none) comes on screen; drafts stay with their chats.
    fn select(&mut self, view: Option<ConversationView>) {
        self.selected = view.as_ref().map(|v| v.conversation_id);
        self.view = view;
        self.set_messages(vec![]);
        self.shown = MESSAGE_PAGE;
        self.keep_from_end = None;
        self.scroll_to = None;
        self.manage = false;
        self.find_member.clear();
        self.new_chat = NewChat::None;
    }
    fn set_unread_zero(&mut self, conv: Uuid) {
        if let Some(c) = self.list.iter_mut().find(|c| c.view.conversation_id == conv) {
            c.unread = 0;
        }
    }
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
    /// The form of "Bu cihazı yeniden kaydet" is open.
    reenroll: bool,
    /// The certificate has run out or was revoked: signing in cannot work any more.
    locked_out: bool,
    has_messages: bool,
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
    /// Window title without the count.
    title: String,
    shown_title: String,
    /// Window focus as of the last frame (read reports only go out while focused).
    focused: bool,
    /// What was waiting when the user last looked or was last called.
    announced: u64,
    tab: Tab,
    banner: Option<(Tone, String, String)>,
    directory: Vec<PendingTrust>,
    find_recipient: String,
    /// Device id of the chosen recipient.
    selected: Option<Uuid>,
    trust_ok: bool,
    copied: bool,
    file: Option<(PathBuf, u64)>,
    file_err: Option<String>,
    /// Sends whose transfer id is not known yet (several may run at once).
    preparing: Vec<(PathBuf, DirectoryEntry)>,
    meta: HashMap<Uuid, TransferMeta>,
    chat: Chat,
    outs: HashMap<Uuid, OutRow>,
    outbox: Vec<TransferView>,
    inbox: Vec<TransferView>,
    senders: HashMap<Uuid, SenderTrust>,
    journal: Vec<JournalEntry>,
    receiving: HashMap<Uuid, (u64, u64, Meter)>,
    receive_result: HashMap<Uuid, Result<String, UiError>>,
    health: Option<Result<String, UiError>>,
    online: Option<bool>,
    /// The live connection ended for good (revoked, refresh refused): only a new sign-in helps.
    session_ended: bool,
    /// The last periodic refresh did not get through.
    stale: bool,
    ask: Option<Ask>,
    /// Text fields keep an undo history: it goes with the password or the user it belongs to.
    forget_typed: bool,
    confirm_close: bool,
    allow_close: bool,
    last_refresh: Instant,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        profile: String,
        title: String,
        offset: time::UtcOffset,
        offline: bool,
    ) -> Self {
        theme::install(&cc.egui_ctx);
        assets::install(&cc.egui_ctx);
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = cc.egui_ctx.clone();
        let worker = Worker::spawn(profile.clone(), tx, std::sync::Arc::new(move || ctx.request_repaint()));
        if offline {
            worker.send(Cmd::Offline);
        }
        Self {
            shown_title: title.clone(),
            title,
            ..Self::with_worker(worker, rx, format!("{profile}-masaustu"), offset)
        }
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
            title: String::new(),
            shown_title: String::new(),
            focused: true,
            announced: 0,
            tab: Tab::Send,
            banner: None,
            directory: vec![],
            find_recipient: String::new(),
            selected: None,
            trust_ok: false,
            copied: false,
            file: None,
            file_err: None,
            preparing: vec![],
            meta: HashMap::new(),
            chat: Chat::default(),
            outs: HashMap::new(),
            outbox: vec![],
            inbox: vec![],
            senders: HashMap::new(),
            journal: vec![],
            receiving: HashMap::new(),
            receive_result: HashMap::new(),
            health: None,
            online: None,
            session_ended: false,
            stale: false,
            ask: None,
            forget_typed: false,
            confirm_close: false,
            allow_close: false,
            last_refresh: Instant::now(),
        }
    }

    fn error(&mut self, e: UiError) {
        self.wiz.busy = false;
        if self.me.is_none() && needs_new_enrollment(&e) {
            self.wiz.locked_out = true;
        }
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
        self.stale = false;
        self.banner = None;
        self.chat = Chat::default();
        self.trust.clear();
        self.ask = None;
        self.forget_typed = true;
        self.announced = 0;
        self.find_recipient.clear();
        self.senders.clear();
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
            Some(true) if self.stale => (Tone::Warn, "Listeler yenilenemiyor"),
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
        sending + uploads + self.receiving.len() + journal + self.chat.posting.len()
    }

    /// Unread messages and files that wait for an answer.
    fn waiting(&self) -> u64 {
        let files = self.inbox.iter().filter(|t| t.state == TransferState::Queued).count();
        self.chat.list.iter().map(|c| c.unread).sum::<u64>() + files as u64
    }

    /// The chat the user is looking at right now.
    fn chat_in_view(&self) -> Option<Uuid> {
        self.chat.selected.filter(|_| self.tab == Tab::Messages && self.focused)
    }

    /// What is on screen counts as read, here and (if allowed) for the others.
    fn read_in_view(&mut self) {
        if let Some(c) = self.chat_in_view() {
            self.chat.set_unread_zero(c);
            self.worker.send(Cmd::MarkRead(c));
        }
    }

    fn chosen(&self) -> Option<&PendingTrust> {
        self.directory.iter().find(|p| Some(p.entry.device_id) == self.selected)
    }

    fn post(&mut self, msg: Outgoing) {
        if let std::collections::hash_map::Entry::Vacant(e) = self.chat.posting.entry(msg.conv) {
            e.insert(msg.clone());
            self.chat.drafts.entry(msg.conv).or_default().post_err = None;
            self.worker.send(Cmd::Post(msg));
        }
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
                cert_expired,
                has_messages,
            } => {
                self.profile_in_use = None;
                self.step = Some(step);
                self.wiz.busy = false;
                self.wiz.has_messages = has_messages;
                self.wiz.locked_out = step == Step::Login && (cert_expired || self.wiz.locked_out);
                self.wiz.reenroll &= step == Step::Login;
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
            Evt::LogoutUnconfirmed => {
                self.banner = Some((
                    Tone::Warn,
                    "Bu cihazdan çıkış yapıldı, sunucuya haber verilemedi.".into(),
                    "Sunucudaki oturum süresi dolunca kendiliğinden kapanır. Cihaz kaybolduysa yöneticinize bildirin."
                        .into(),
                ));
            }
            Evt::Wiped => {
                self.banner = Some((Tone::Ok, "Bu cihazdaki mesajlar silindi.".into(), String::new()));
            }
            Evt::Directory(d) => {
                let key = |p: &PendingTrust| {
                    let e = &p.entry;
                    (e.fingerprint.clone(), p.status, e.user_id, e.display_name.clone())
                };
                let before = self.chosen().map(key);
                self.directory = d;
                // The tick was given for this very key of this very person.
                if self.chosen().map(key) != before {
                    self.trust_ok = false;
                    self.copied = false;
                }
                if self.chosen().is_none() {
                    self.selected = None;
                }
            }
            Evt::RefreshFailed => self.stale = true,
            Evt::Lists {
                inbox,
                senders,
                outbox,
                journal,
            } => {
                self.stale = false;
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
                self.senders = senders;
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
                                logic::sent_label(v.state, None).0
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
            Evt::Received {
                id,
                path,
                status,
                warning,
            } => {
                self.receiving.remove(&id);
                let warning = warning.map(|w| format!("\n{w}")).unwrap_or_default();
                self.receive_result
                    .insert(id, Ok(format!("{status}: {}{warning}", path.display())));
            }
            Evt::ReceiveFailed { id, err } => {
                self.receiving.remove(&id);
                self.receive_result.insert(id, Err(err));
            }
            Evt::SenderCheck { id, dir, pending } => {
                self.receiving.remove(&id);
                self.trust
                    .push(TrustAsk::new(TrustFor::Receive { id, dir }, vec![pending]));
            }
            Evt::Health(h) => self.health = Some(h),
            Evt::WatchEnded(e) => {
                self.session_ended = true;
                self.wiz.locked_out |= e.as_ref().is_some_and(needs_new_enrollment);
            }
            Evt::Error(e) => self.error(e),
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
            // Asked for while a login was under way: the signed-in view is not made read-only.
            Evt::Offline { .. } if self.me.is_some() => {}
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
                // Its own answer says what was read; the list may be older.
                if let Some(c) = self.chat_in_view() {
                    self.chat.set_unread_zero(c);
                }
            }
            Evt::HiddenMessages { failed, newer } => self.chat.hidden = (failed, newer),
            Evt::Chat { view, messages } => {
                if self.chat.selected == Some(view.conversation_id) {
                    self.chat.set_messages(messages);
                    if let Some(c) = self
                        .chat
                        .list
                        .iter_mut()
                        .find(|c| c.view.conversation_id == view.conversation_id)
                    {
                        c.view = view.clone();
                    }
                    self.chat.view = Some(view);
                    self.read_in_view();
                }
            }
            Evt::ChatLocal { conv, messages } => {
                if self.chat.selected == Some(conv) {
                    self.chat.set_messages(messages);
                }
            }
            Evt::ChatCreated(v) => {
                self.chat.picked.clear();
                self.chat.group_title.clear();
                self.chat.select(Some(v));
            }
            Evt::TrustNeeded { msg, pending } => {
                self.chat.posting.remove(&msg.conv);
                self.trust.push(TrustAsk::new(TrustFor::Post(msg), pending));
            }
            Evt::Posted { conv, missed } => {
                if let Some(note) = missed {
                    self.banner = Some((Tone::Warn, "Dosya bazı cihazlara ulaşmadı.".into(), note));
                }
                // Only what was sent goes; what the user wrote meanwhile stays.
                if let Some(sent) = self.chat.posting.remove(&conv)
                    && let Some(d) = self.chat.drafts.get_mut(&conv)
                {
                    if d.text.trim() == sent.text {
                        d.text.clear();
                    }
                    if d.reply_to == sent.reply_to {
                        d.reply_to = None;
                    }
                    if d.attach.as_ref().map(|a| &a.0) == sent.file.as_ref() {
                        d.attach = None;
                    }
                }
            }
            Evt::PostFailed { conv, err } => {
                self.chat.posting.remove(&conv);
                self.chat.drafts.entry(conv).or_default().post_err = Some(err);
            }
            Evt::Left(conv) => {
                self.chat.drafts.remove(&conv);
                if self.chat.selected == Some(conv) {
                    self.chat.select(None);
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
                // The client has stored them already.
                if self.chat.selected == Some(conversation_id) {
                    self.worker.send(Cmd::ShowLocal(conversation_id));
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
                    if state == TransferState::Queued || state.is_terminal() {
                        // An upload that got through after all has no failure to show.
                        r.local_err = None;
                    }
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

/// The edge accepts this device no more, whatever the password.
fn needs_new_enrollment(e: &UiError) -> bool {
    e.code == "CERT_EXPIRED" || e.code.eq_ignore_ascii_case("certificate_revoked")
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
    let r = ui.label(
        RichText::new(tr_upper(t))
            .font(FontId::new(20.0, theme::display()))
            .color(INK),
    );
    // Read as written, not letter by letter.
    r.widget_info(|| WidgetInfo::labeled(Role::Heading, true, t));
}

fn label_small(ui: &mut Ui, t: &str) -> Response {
    let r = ui.label(
        RichText::new(tr_upper(t))
            .font(FontId::new(11.5, theme::bold()))
            .color(MUTED),
    );
    r.widget_info(|| WidgetInfo::labeled(Role::Label, true, t));
    r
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
            let size = Vec2::new(170.0, 65.0);
            let img = egui::Image::new(egui::load::SizedTexture::new(a.bos_durum.id(), size));
            assets::decoration(ui, img, size);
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
    clicked(ui.add_enabled(enabled, b), enabled, text)
}

/// `name`: what a screen reader says for the button.
fn clicked(r: Response, enabled: bool, name: &str) -> bool {
    r.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, name));
    scroll_to_focus(&r);
    r.clicked()
}

/// What Tab reaches comes into view.
fn scroll_to_focus(r: &Response) {
    if r.gained_focus() {
        r.scroll_to_me(None);
    }
}

fn small_button(ui: &mut Ui, text: &str, name: &str) -> bool {
    let r = ui.small_button(text);
    clicked(r, true, name)
}

fn secondary(ui: &mut Ui, text: &str, enabled: bool) -> bool {
    secondary_named(ui, text, text, enabled)
}

fn secondary_named(ui: &mut Ui, text: &str, name: &str, enabled: bool) -> bool {
    let label = RichText::new(text).color(if enabled { INK } else { MUTED });
    let b = match logic::action_icon(text).and_then(|i| assets::icon(i, 16.0)) {
        Some(img) => egui::Button::image_and_text(img, label),
        None => egui::Button::new(label),
    }
    .fill(SURFACE)
    .stroke(Stroke::new(1.0, theme::LINE_STRONG))
    .corner_radius(CornerRadius::same(2));
    clicked(ui.add_enabled(enabled, b), enabled, name)
}

/// A row of a list: one control that Tab reaches, Enter or Space chooses and a screen reader names.
fn row(
    ui: &mut Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    selected: bool,
    name: &str,
    add: impl FnOnce(&mut Ui),
) -> bool {
    let shown = Frame::new()
        .fill(if selected { theme::tone(Tone::Info).1 } else { SURFACE })
        .stroke(Stroke::new(1.0, if selected { STEEL } else { LINE }))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.style_mut().interaction.selectable_labels = false;
            // `name` says it all; the parts would only be read a second time.
            ui.ctx().accesskit_node_builder(ui.unique_id(), |b| b.set_hidden());
            ui.set_width(ui.available_width());
            add(ui);
        });
    // Not from the place on screen: a banner above must not take the focus away.
    let r = ui.interact(shown.response.rect, egui::Id::unique(("row", id)), egui::Sense::click());
    r.widget_info(|| WidgetInfo::selected(Role::Button, true, selected, name));
    scroll_to_focus(&r);
    r.clicked()
}

/// The part of a long list that fits: matches of the search, the first [`PICK_ROWS`] of them.
fn picks<'a, T>(all: &'a [T], query: &str, text: impl Fn(&T) -> String) -> (Vec<&'a T>, usize) {
    let q = logic::search_fold(query);
    let mut hits: Vec<&T> = all
        .iter()
        .filter(|t| q.is_empty() || logic::search_fold(&text(t)).contains(&q))
        .collect();
    let n = hits.len();
    hits.truncate(PICK_ROWS);
    (hits, n)
}

/// Search field and bounded list of `all`.
fn pick_list<T>(
    ui: &mut Ui,
    field: &str,
    all: &[T],
    query: &mut String,
    text: impl Fn(&T) -> String,
    mut add: impl FnMut(&mut Ui, &T),
) {
    text_field(ui, field, query, false, "Ad yazın");
    ui.add_space(4.0);
    let (hits, n) = picks(all, query, text);
    if n == 0 {
        ui.label(RichText::new("Aramanızla eşleşen kayıt yok.").color(MUTED));
    }
    egui::ScrollArea::vertical()
        .id_salt(field)
        .max_height(260.0)
        .show(ui, |ui| hits.iter().for_each(|t| add(ui, t)));
    if n > PICK_ROWS {
        ui.label(
            RichText::new(format!(
                "{} kayıttan ilk {PICK_ROWS} tanesi gösteriliyor. Daraltmak için ad yazın.",
                logic::group_int(n as u64)
            ))
            .color(MUTED)
            .size(12.5),
        );
    }
}

fn kv(ui: &mut Ui, k: &str, v: impl Into<String>) {
    ui.horizontal(|ui| {
        ui.add_sized([180.0, 20.0], egui::Label::new(RichText::new(k).color(MUTED)));
        ui.label(v.into());
    });
}

fn text_field(ui: &mut Ui, label: &str, v: &mut String, password: bool, hint: &str) -> Response {
    let name = label_small(ui, label);
    field_frame(ui, |ui| {
        let r = ui
            .add(
                egui::TextEdit::singleline(v)
                    // A message that appears above must not end the typing.
                    .id(egui::Id::unique(("field", label)))
                    .password(password)
                    .hint_text(hint)
                    .desired_width(420.0)
                    .frame(Frame::NONE.inner_margin(Margin::symmetric(8, 6))),
            )
            .labelled_by(name.id);
        scroll_to_focus(&r);
        r
    })
}

fn field_frame<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0, theme::FIELD_LINE))
        .corner_radius(CornerRadius::same(2))
        .show(ui, add)
        .inner
}

/// Frame around the control that has the keyboard, drawn over everything.
fn focus_ring(ctx: &egui::Context) {
    let Some(r) = ctx
        .memory(|m| m.focused())
        .and_then(|id| ctx.read_response(id))
        .filter(|r| r.interact_rect.is_positive())
    else {
        return;
    };
    ctx.layer_painter(r.layer_id).rect_stroke(
        r.interact_rect.expand(2.0),
        CornerRadius::same(3),
        Stroke::new(2.0, STEEL),
        egui::StrokeKind::Outside,
    );
}

/// Files dropped on the window in this frame: the first one, and a note if there were more.
fn dropped(ui: &Ui) -> Option<(PathBuf, Option<String>)> {
    let paths: Vec<PathBuf> = ui
        .ctx()
        .input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
    let n = paths.len();
    let note = (n > 1).then(|| format!("{n} dosya bırakıldı, yalnız ilki alındı. Dosyaları tek tek gönderin."));
    paths.into_iter().next().map(|p| (p, note))
}

fn path_name(p: &std::path::Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

// ------------------------------------------------------------------ app

impl eframe::App for App {
    /// Also called while the window is hidden, when nothing is drawn.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl App {
    fn tick(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            self.handle(ev);
        }
        if std::mem::take(&mut self.forget_typed) {
            ctx.data_mut(|d| d.clear());
        }
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        let back = focused && !self.focused;
        self.focused = focused;
        if back {
            self.read_in_view();
        }
        self.call_user(ctx);
        if self.me.is_some() && !self.session_ended && self.last_refresh.elapsed().as_secs() >= 15 {
            self.last_refresh = Instant::now();
            self.worker.send(Cmd::AutoRefresh);
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(
            if !self.preparing.is_empty() || !self.receiving.is_empty() {
                250
            } else {
                1000
            },
        ));
    }

    /// While the user looks elsewhere: the number of waiting things in the title, and one quiet
    /// call for each new one.
    fn call_user(&mut self, ctx: &egui::Context) {
        let n = self.waiting();
        let title = if self.focused || n == 0 {
            self.title.clone()
        } else {
            format!("({n}) {}", self.title)
        };
        if title != self.shown_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.shown_title = title;
        }
        if !self.focused && n > self.announced {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
        self.announced = n;
    }

    fn draw(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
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
                                    let r =
                                        ui.label(RichText::new(&msg).color(fg).font(FontId::new(14.0, theme::bold())));
                                    ctx.accesskit_node_builder(r.id, |b| b.set_live(egui::accesskit::Live::Polite));
                                    if !hint.is_empty() {
                                        ui.label(RichText::new(&hint).color(fg));
                                    }
                                });
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    if small_button(ui, "Kapat", "Bildirimi kapat") {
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
        self.ask_modal(&ctx);
        if self.confirm_close {
            egui::Modal::new(egui::Id::unique("close")).show(&ctx, |ui| {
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
        focus_ring(&ctx);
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
                r.widget_info(|| WidgetInfo::selected(Role::Tab, true, active, &name));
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
        // Automatic polling while the administrator has not decided.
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
        self.enroll_fields(ui);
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
                self.take_password(),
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
        // Another user cannot enroll before these are gone.
        if self.wiz.has_messages && secondary(ui, "Bu cihazdaki mesajları sil…", !self.wiz.busy) {
            self.ask = Some(Ask::Wipe { forget_devices: false });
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
                RichText::new("Bu izi yöneticinize okuyun")
                    .font(FontId::new(18.0, theme::bold()))
                    .color(INK),
            );
        });
        ui.label(RichText::new("Yöneticinizi arayın ya da yanına gidin. Siz okurken o izi panele yazar; iz tutarsa cihazınız onaylanır. Boşluklar yalnız okumayı kolaylaştırır. Büyük ve küçük harfleri belirtin. İzi e-posta veya sohbetle göndermeyin.").color(MUTED));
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
                    // Not to be copied: it is worth something only when it is read out.
                    let text = RichText::new(row.join("  ")).font(FontId::monospace(30.0)).color(INK);
                    ui.add(egui::Label::new(text).selectable(false));
                }
            });
        ui.add_space(10.0);
        if self.wiz.manual_wait {
            ui.label("Bu cihaz elle akışla kaydedildi; onayı giriş deneyerek denetleyin.");
            text_field(ui, "Parola", &mut self.wiz.pass, true, "");
            if primary(ui, "Durumu yenile", !self.wiz.pass.is_empty() && !self.wiz.busy) {
                self.login();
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

    /// The password leaves the form with the command that needs it.
    fn take_password(&mut self) -> Zeroizing<String> {
        self.forget_typed = true;
        std::mem::take(&mut self.wiz.pass)
    }

    fn login(&mut self) {
        self.wiz.busy = true;
        let pass = self.take_password();
        self.worker.send(Cmd::Login {
            user: self.wiz.user.clone(),
            pass,
        });
    }

    fn wiz_login(&mut self, ui: &mut Ui) {
        if self.wiz.reenroll {
            return self.wiz_reenroll(ui);
        }
        if self.wiz.locked_out {
            section_title(ui, "Bu cihazın yeniden kaydı gerekiyor");
            ui.label("Cihaz sertifikasının süresi dolmuş ya da yönetici bu cihazı iptal etmiş. Yöneticinizden yeni bir kayıt kodu isteyin ve cihazı yeniden kaydedin. Bu cihazdaki mesajlarınız durur.");
            if primary(ui, "Bu cihazı yeniden kaydet…", !self.wiz.busy) {
                self.wiz.reenroll = true;
            }
            ui.add_space(10.0);
            ui.separator();
        }
        section_title(ui, "Oturum aç");
        let user = text_field(ui, "Kullanıcı adı", &mut self.wiz.user, false, "");
        let pass = text_field(ui, "Parola", &mut self.wiz.pass, true, "");
        let enter = (user.lost_focus() || pass.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let ready = !self.wiz.user.is_empty() && !self.wiz.pass.is_empty() && !self.wiz.busy;
        if primary(ui, "Giriş", ready) || (enter && ready) {
            self.login();
        }
        ui.add_space(6.0);
        if secondary(ui, "Mesajları çevrimdışı görüntüle", true) {
            self.worker.send(Cmd::Offline);
        }
        ui.label(
            RichText::new("Sunucuya ulaşılamıyorsa bu cihazdaki şifreli mesajları salt okunur açar.")
                .color(MUTED)
                .size(12.0),
        );
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if !self.wiz.locked_out && secondary(ui, "Bu cihazı yeniden kaydet…", !self.wiz.busy) {
                self.wiz.reenroll = true;
            }
            if self.wiz.has_messages && secondary(ui, "Bu cihazdaki mesajları sil…", !self.wiz.busy) {
                self.ask = Some(Ask::Wipe { forget_devices: false });
            }
        });
    }

    fn wiz_reenroll(&mut self, ui: &mut Ui) {
        section_title(ui, "Bu cihazı yeniden kaydet");
        ui.label("Sertifikasının süresi dolan ya da iptal edilen cihaz için kullanılır. Yöneticinizden yeni bir kayıt kodu alın. Yeni anahtarlar bu cihazda üretilir ve yönetici cihazı yeniden onaylar.");
        self.enroll_fields(ui);
        ui.add_space(6.0);
        let ok = logic::validate_enroll(&self.wiz.code, &self.wiz.user, &self.wiz.pass).is_ok();
        ui.horizontal(|ui| {
            if primary(ui, "Yeniden kaydet…", ok && !self.wiz.busy) {
                self.ask = Some(Ask::Reenroll);
            }
            if secondary(ui, "Vazgeç", !self.wiz.busy) {
                self.wiz.reenroll = false;
                let _ = self.take_password();
            }
        });
    }

    fn enroll_fields(&mut self, ui: &mut Ui) {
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
        if let Some((p, note)) = dropped(ui) {
            self.take_file(p);
            self.file_err = self.file_err.take().or(note);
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
            if self.directory.is_empty() {
                return;
            }
            let mut picked = None;
            let chosen = self.selected;
            pick_list(
                ui,
                "Alıcı ara",
                &self.directory,
                &mut self.find_recipient,
                |p| format!("{} {}", p.entry.display_name, p.entry.device_name),
                |ui, p| {
                    let e = &p.entry;
                    let (label, tone) = match p.status {
                        TrustStatus::Known => ("Doğrulanmış anahtar", Tone::Ok),
                        _ => TrustCase::of(p).badge(),
                    };
                    let name = format!("{}, {}, {label}", e.display_name, e.device_name);
                    if row(ui, e.device_id, chosen == Some(e.device_id), &name, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&e.display_name).font(FontId::new(14.5, theme::bold())));
                            ui.label(
                                RichText::new(format!("{} · anahtar sürümü {}", e.device_name, e.key_version))
                                    .color(MUTED),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| badge(ui, label, tone));
                        });
                    }) {
                        picked = Some(e.device_id);
                    }
                },
            );
            if picked.is_some() && picked != self.selected {
                self.selected = picked;
                self.trust_ok = false;
                self.copied = false;
            }
        });
        ui.add_space(10.0);
        let selected = self.chosen().cloned();
        if let Some(p) = &selected {
            let own = Some(p.entry.user_id) == self.my_user();
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    assets::show_icon(ui, "fingerprint", 20.0);
                    section_title(ui, "Parmak izi");
                });
                ui.label(
                    RichText::new(format!("{} · {}", p.entry.display_name, p.entry.device_name))
                        .font(FontId::new(14.0, theme::bold())),
                );
                let fp = logic::group_fingerprint(&p.entry.fingerprint);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&fp).font(FontId::monospace(14.0)).color(INK));
                    let text = if self.copied { "Kopyalandı" } else { "Kopyala" };
                    if small_button(ui, text, "Alıcının parmak izini kopyala") {
                        ui.ctx().copy_text(fp.clone());
                        self.copied = true;
                    }
                });
                if p.status == TrustStatus::Known {
                    ui.label(
                        RichText::new("Bu anahtar daha önce onaylandı ve değişmedi.").color(theme::tone(Tone::Ok).0),
                    );
                } else {
                    let case = TrustCase::of(p);
                    let color = if case.alarming() {
                        theme::tone(Tone::Err).0
                    } else {
                        theme::TEXT
                    };
                    ui.label(RichText::new(logic::trust_text(p, own)).color(color));
                    let tick = if case.alarming() {
                        "Yeni parmak izini alıcıyla konuşarak doğruladım."
                    } else {
                        "Parmak izini alıcıyla karşılaştırdım, aynı."
                    };
                    ui.checkbox(&mut self.trust_ok, tick);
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
            .is_some_and(|p| p.status == TrustStatus::Known || self.trust_ok)
            && self.file.is_some();
        ui.horizontal(|ui| {
            if primary(ui, "Gönder", ready) {
                let PendingTrust {
                    entry: e, status: t, ..
                } = selected.clone().unwrap();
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
                self.selected = None;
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
            .map(|p| &p.entry)
            .find(|e| e.device_id == t.sender_device_id)
            .map(|e| format!("{} ({})", e.display_name, e.device_name))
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
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(self.sender_name(&t)).font(FontId::new(14.5, theme::bold())));
                            if let Some(s) = self.senders.get(&t.transfer_id) {
                                let (l, tone) = logic::sender_badge(*s);
                                badge(ui, l, tone);
                            }
                        });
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
                                self.ask = Some(Ask::Reject {
                                    id: t.transfer_id,
                                    from: self.sender_name(&t),
                                });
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
                        if let Some(file) = logic::received_file(e)
                            && small_button(ui, "Klasörde göster", "Klasörde göster")
                            && let Err(err) = reveal(file)
                        {
                            self.receive_result.insert(e.transfer_id, Err(err));
                        }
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
                        .find(|p| p.entry.device_id == v.recipient_device_id)
                        .map(|p| p.entry.display_name.clone())
                })
            })
            .unwrap_or_else(|| "—".into());
        let receipt = meta.and_then(|m| m.receipt);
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
                    let (l, t) = logic::sent_label(s, receipt);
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
                me.device_status.as_deref().map_or("—", logic::device_status_label),
            );
            kv(ui, "Kurum adresi", info.4.clone());
            if secondary(ui, "Çıkış yap", true) {
                self.ask = Some(Ask::Logout {
                    wipe: false,
                    forget_devices: false,
                });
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
                "Kurum sunucunuzun sürümü okundu bilgisini desteklemiyor."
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
                None => kv(ui, "Kurum sunucusu", "Ölçülmedi"),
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

/// Open the folder of a received file in the file manager.
fn reveal(file: &Path) -> Result<(), UiError> {
    if !file.exists() {
        return Err(UiError::msg(
            "Dosya artık bu klasörde değil. Taşınmış ya da silinmiş olabilir.",
        ));
    }
    let mut child = logic::reveal_command(file)
        .spawn()
        .map_err(|_| UiError::msg("Klasör açılamadı. Yukarıdaki yolu dosya yöneticisinde açın."))?;
    std::thread::spawn(move || child.wait());
    Ok(())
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
            .filter(|p| Some(p.entry.user_id) != me)
            .map(|p| (p.entry.user_id, p.entry.display_name.clone()))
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
        if self.chat.hidden != self.chat.hidden_seen
            && let Some(note) = logic::hidden_messages_note(self.chat.hidden.0, self.chat.hidden.1)
        {
            let (fg, bg) = theme::tone(Tone::Warn);
            Frame::new()
                .fill(bg)
                .stroke(Stroke::new(1.0, fg.gamma_multiply(0.4)))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        if small_button(ui, "Tamam", "Gösterilmeyen mesaj notunu kapat") {
                            self.chat.hidden_seen = self.chat.hidden;
                        }
                        ui.add(egui::Label::new(RichText::new(note).color(fg)).wrap());
                    });
                });
            ui.add_space(8.0);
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
            section_title(ui, "Sohbetler");
            if online {
                ui.horizontal(|ui| {
                    if secondary(ui, "Kişisel mesaj", true) {
                        self.chat.new_chat = NewChat::Direct;
                        self.chat.picked.clear();
                        self.chat.find_person.clear();
                        self.worker.send(Cmd::Directory);
                    }
                    if secondary(ui, "Grup oluştur", true) {
                        self.chat.new_chat = NewChat::Group;
                        self.chat.picked.clear();
                        self.chat.find_person.clear();
                        self.worker.send(Cmd::Directory);
                    }
                });
            }
            ui.add_space(6.0);
            if self.chat.list.is_empty() {
                let t = if online {
                    "Henüz sohbet yok. Kişisel mesaj veya grup başlatın."
                } else {
                    "Bu cihazda kayıtlı sohbet yok."
                };
                empty_state(ui, t);
            }
            let list = self.chat.list.clone();
            for c in &list {
                let id = c.view.conversation_id;
                let sel = self.chat.selected == Some(id);
                let title = self.chat_title(&c.view);
                let name = if c.unread > 0 {
                    format!("{title}, {} yeni mesaj", c.unread)
                } else {
                    title.clone()
                };
                let clicked = row(ui, id, sel, &name, |ui| {
                    ui.horizontal(|ui| {
                        let kind = if c.view.kind == ConversationKind::Group {
                            "Grup"
                        } else {
                            "Kişisel"
                        };
                        ui.label(RichText::new(&title).font(FontId::new(14.0, theme::bold())));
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
                if clicked {
                    self.chat.select(Some(c.view.clone()));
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
                ui.label(RichText::new("Soldan bir sohbet seçin. Mesajlar uçtan uca şifrelidir. Kurum sunucusu içeriği, yanıtları ve dosya adlarını göremez.").color(MUTED));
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
                            self.ask = Some(Ask::Leave {
                                conv: view.conversation_id,
                                title: self.chat_title(&view),
                            });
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
            let mut area = egui::ScrollArea::vertical()
                .id_salt(("chat-msgs", view.conversation_id))
                .max_height(list_h - 40.0)
                .stick_to_bottom(true)
                .auto_shrink([false, false]);
            if let Some(y) = self.chat.scroll_to.take() {
                area = area.vertical_scroll_offset(y);
            }
            let mut more = false;
            let out = area.show(ui, |ui| {
                if self.chat.messages.is_empty() {
                    empty_state(ui, "Bu sohbette mesaj yok.");
                }
                // Taken out for the frame, not cloned: the rows need `&mut self`.
                let msgs = std::mem::take(&mut self.chat.messages);
                let from = msgs.len().saturating_sub(self.chat.shown);
                if from > 0 {
                    ui.vertical_centered(|ui| more = secondary(ui, "Öncekileri göster", true));
                    ui.add_space(4.0);
                }
                for m in &msgs[from..] {
                    let quoted = m.reply_to.and_then(|r| self.chat.index.get(&r)).map(|i| &msgs[*i]);
                    self.message_row(ui, m, quoted, now, online);
                }
                self.chat.messages = msgs;
            });
            // The message on screen stays where it is while older ones are added above it.
            if let Some(d) = self.chat.keep_from_end.take() {
                self.chat.scroll_to = Some((out.content_size.y - d).max(0.0));
                ui.ctx().request_discard("older messages");
            }
            if more {
                self.chat.shown += MESSAGE_PAGE;
                self.chat.keep_from_end = Some(out.content_size.y - out.state.clamped_offset().y);
                ui.ctx().request_repaint();
            }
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
        quoted: Option<&StoredMessage>,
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
                    if m.sender_trust != SenderTrust::Known {
                        let (l, t) = logic::sender_badge(m.sender_trust);
                        badge(ui, l, t);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let short: String = m.text.chars().take(40).collect();
                        if online && small_button(ui, "Yanıtla", &format!("Yanıtla: {short}")) {
                            self.chat.drafts.entry(m.conversation_id).or_default().reply_to = Some(m.message_id);
                        }
                        if m.outgoing {
                            let (icon, l, t) = logic::message_status(m);
                            badge_icon(ui, Some(icon), &l, t);
                        }
                    });
                });
                if let Some(note) = logic::clock_note(m) {
                    ui.label(RichText::new(note).color(MUTED).size(12.0));
                }
                if m.reply_to.is_some() {
                    let quoted = quoted
                        .map(|x| {
                            format!(
                                "{}: {}",
                                self.member_name(x.sender_user_id),
                                x.text.chars().take(80).collect::<String>()
                            )
                        })
                        .unwrap_or_else(|| "Yanıtlanan mesaj bu cihazda yok".into());
                    ui.label(RichText::new(format!("Yanıt: {quoted}")).color(MUTED).size(12.5));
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
        if let Some((p, note)) = dropped(ui) {
            self.attach_file(conv, p);
            let d = self.chat.drafts.entry(conv).or_default();
            d.attach_err = d.attach_err.take().or(note);
        }
        let sending = self.chat.posting.contains_key(&conv);
        // Taken out for the frame; only this chat's draft is on screen.
        let mut d = self.chat.drafts.remove(&conv).unwrap_or_default();
        let (mut send, mut pick) = (false, false);
        card(ui, |ui| {
            if let Some(r) = d.reply_to {
                ui.horizontal(|ui| {
                    let q = self
                        .chat
                        .index
                        .get(&r)
                        .and_then(|i| self.chat.messages.get(*i))
                        .map(|m| m.text.chars().take(60).collect::<String>())
                        .unwrap_or_default();
                    ui.label(RichText::new(format!("Yanıt: {q}")).color(MUTED));
                    if small_button(ui, "Vazgeç", "Yanıtlamaktan vazgeç") {
                        d.reply_to = None;
                    }
                });
            }
            field_frame(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut d.text)
                        // Its own undo history: Ctrl+Z must not bring up what another chat got.
                        .id(egui::Id::unique(("compose", conv)))
                        .hint_text("Mesaj yazın")
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .frame(Frame::NONE.inner_margin(Margin::symmetric(8, 6))),
                )
                .accessible_name("Mesaj");
            });
            if let Some(e) = &d.attach_err {
                ui.label(RichText::new(e).color(theme::tone(Tone::Err).0));
            }
            if let Some(e) = &d.post_err {
                result_line(ui, &Err(e.clone()));
            }
            ui.horizontal(|ui| {
                let ready = (!d.text.trim().is_empty() || d.attach.is_some()) && !sending;
                let label = if d.attach.is_some() {
                    "Dosyayla gönder"
                } else {
                    "Gönder"
                };
                send = primary(ui, label, ready);
                pick = secondary(ui, "Dosya ekle…", !sending);
                if let Some((p, n)) = d.attach.clone() {
                    ui.label(RichText::new(format!("{} · {}", path_name(&p), logic::format_bytes(n))).color(INK));
                    if small_button(ui, "Kaldır", "Eklenen dosyayı kaldır") {
                        d.attach = None;
                    }
                }
                if sending {
                    ui.label(RichText::new("Şifreleniyor ve gönderiliyor…").color(MUTED));
                }
            });
            if d.attach.is_some() {
                ui.label(RichText::new("Dosya, sohbetteki her cihaz için ayrı şifrelenir. Gidişini Giden sekmesinden izleyebilirsiniz.").color(MUTED).size(12.0));
            }
        });
        let msg = send.then(|| Outgoing {
            conv,
            text: d.text.trim().to_owned(),
            reply_to: d.reply_to,
            file: d.attach.as_ref().map(|a| a.0.clone()),
            approvals: vec![],
        });
        self.chat.drafts.insert(conv, d);
        if let Some(m) = msg {
            self.post(m);
        }
        if pick && let Some(p) = rfd::FileDialog::new().pick_file() {
            self.attach_file(conv, p);
        }
    }

    fn attach_file(&mut self, conv: Uuid, p: PathBuf) {
        let d = self.chat.drafts.entry(conv).or_default();
        match logic::validate_source(&p) {
            Ok(n) => {
                d.attach = Some((p, n));
                d.attach_err = None;
            }
            Err(e) => {
                d.attach = None;
                d.attach_err = Some(format!("{}: {e}", path_name(&p)));
            }
        }
    }

    fn members_panel(&mut self, ui: &mut Ui, view: &ConversationView, owner: bool) {
        let me = self.my_user();
        for m in &view.members {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&m.display_name).color(INK));
                if m.role == MemberRole::Owner {
                    badge(ui, "Grup sahibi", Tone::Info);
                }
                if owner && Some(m.user_id) != me {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if secondary_named(ui, "Çıkar", &format!("Gruptan çıkar: {}", m.display_name), true) {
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
                let mut add = None;
                pick_list(
                    ui,
                    "Üye ekle",
                    &candidates,
                    &mut self.chat.find_member,
                    |(_, n)| n.clone(),
                    |ui, (u, n)| {
                        if secondary_named(ui, &format!("+ {n}"), &format!("Gruba ekle: {n}"), true) {
                            add = Some(*u);
                        }
                    },
                );
                if let Some(u) = add {
                    self.worker.send(Cmd::UpdateMembers {
                        conv: view.conversation_id,
                        add: vec![u],
                        remove: vec![],
                    });
                }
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
            }
            if people.is_empty() {
                ui.label(RichText::new("Dizinde başka kullanıcı yok.").color(MUTED));
            } else {
                let mut hit = None;
                let picked = &self.chat.picked;
                pick_list(
                    ui,
                    "Kişi ara",
                    &people,
                    &mut self.chat.find_person,
                    |(_, n)| n.clone(),
                    |ui, (u, n)| {
                        if row(ui, ("person", u), picked.contains(u), n, |ui| {
                            ui.label(n);
                        }) {
                            hit = Some(*u);
                        }
                    },
                );
                match hit {
                    Some(u) if !group => self.worker.send(Cmd::NewDirect(u)),
                    Some(u) if !self.chat.picked.remove(&u) => {
                        self.chat.picked.insert(u);
                    }
                    _ => {}
                }
                if group {
                    ui.label(RichText::new(format!("{} kişi seçildi", self.chat.picked.len())).color(MUTED));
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

    fn trust_modal(&mut self, ctx: &egui::Context) {
        let me = self.my_user();
        let Some(ask) = self.trust.first_mut() else { return };
        let (what, yes, no) = match ask.then {
            TrustFor::Post(_) => (
                "Mesajınız henüz gönderilmedi. Aşağıdaki cihazları onaylarsanız onlar için de şifrelenir.",
                "Onayla ve gönder",
                "Gönderme",
            ),
            TrustFor::Receive { .. } => (
                "Dosya henüz indirilmedi. Önce dosyanın kimden geldiğinden emin olun.",
                "Onayla ve al",
                "Alma",
            ),
        };
        let alarming = ask.alarming();
        let (mut close, mut accept) = (false, false);
        egui::Modal::new(egui::Id::unique("chat-trust")).show(ctx, |ui| {
            ui.set_width(520.0);
            section_title(ui, "Cihaz parmak izi onayı");
            ui.label(what);
            egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                for (p, ok) in ask.pending.iter_mut() {
                    trust_card(ui, p, Some(p.entry.user_id) == me, ok);
                }
            });
            ui.separator();
            let new = ask.pending.iter().filter(|(p, _)| !TrustCase::of(p).alarming()).count();
            if new > 0 {
                let tick = if new == 1 {
                    "Parmak izini telefonda ya da yüz yüze karşılaştırdım, aynı."
                } else {
                    "Yeni cihazların parmak izlerini telefonda ya da yüz yüze karşılaştırdım, hepsi aynı."
                };
                ui.checkbox(&mut ask.rest, tick);
            }
            ui.label(
                RichText::new("Onayınız hatırlanır. Aynı cihaz ve anahtar için bir daha sorulmaz.")
                    .color(MUTED)
                    .size(12.5),
            );
            ui.horizontal(|ui| {
                // A device that is not what it was: stopping is the button that stands out.
                if alarming {
                    close = primary(ui, no, true);
                    accept = secondary(ui, yes, ask.ready());
                } else {
                    accept = primary(ui, yes, ask.ready());
                    close = secondary(ui, no, true);
                }
            });
        });
        if accept || close {
            let ask = self.trust.remove(0);
            if accept {
                self.confirm_trust(ask);
            }
        }
    }

    fn ask_modal(&mut self, ctx: &egui::Context) {
        let unfinished = self.unfinished();
        let Some(ask) = self.ask.as_mut() else { return };
        let (title, text, no, yes) = match ask {
            Ask::Leave { title, .. } => (
                "Gruptan ayrıl",
                format!("“{title}” grubundan ayrılırsanız yeni mesajları göremezsiniz. Geri dönmek için grup sahibinin sizi yeniden eklemesi gerekir."),
                "Grupta kal",
                "Gruptan ayrıl",
            ),
            Ask::Reject { from, .. } => (
                "Dosyayı reddet",
                format!("{from} tarafından gönderilen dosyayı reddederseniz indiremezsiniz. Dosyayı isterseniz gönderenin yeniden göndermesi gerekir."),
                "Vazgeç",
                "Reddet",
            ),
            Ask::Reenroll => (
                "Bu cihazı yeniden kaydet",
                "Bu cihazın şimdiki anahtarları ve sertifikası silinir. Yönetici yeni parmak izini onaylayana kadar giriş yapamazsınız. Bu cihazdaki mesajlar kalır. Size gönderilen ama henüz almadığınız dosya ve mesajlar açılamaz, yeniden istemeniz gerekir.".into(),
                "Vazgeç",
                "Yeniden kaydet",
            ),
            Ask::Logout { .. } => (
                "Çıkış yap",
                if unfinished > 0 {
                    format!("{unfinished} iş henüz bitmedi. Çıkarsanız durur ve yeniden giriş yaptığınızda sürer.")
                } else {
                    "Yeniden girmek için parolanız gerekir.".into()
                },
                "Vazgeç",
                "Çıkış yap",
            ),
            Ask::Wipe { .. } => (
                "Bu cihazdaki mesajları sil",
                "Bu cihazdaki mesajlar ve aktarım kayıtları silinir, geri getirilemez. Kaydettiğiniz dosyalara ve diğer cihazlarınıza dokunulmaz.".into(),
                "Vazgeç",
                "Mesajları sil",
            ),
        };
        let (mut close, mut go) = (false, false);
        egui::Modal::new(egui::Id::unique("ask")).show(ctx, |ui| {
            ui.set_width(460.0);
            section_title(ui, title);
            ui.label(text);
            let forget = match ask {
                Ask::Logout { wipe, forget_devices } => {
                    ui.checkbox(wipe, "Bu cihazdaki mesajları da sil");
                    ui.label(
                        RichText::new(if *wipe {
                            "Mesajlar ve aktarım kayıtları silinir, geri getirilemez. Yarım kalan işler sürdürülemez."
                        } else {
                            "Seçmezseniz mesajlar bu cihazda şifreli kalır ve çevrimdışı görüntülenebilir."
                        })
                        .color(MUTED)
                        .size(12.5),
                    );
                    wipe.then_some(forget_devices)
                }
                Ask::Wipe { forget_devices } => Some(forget_devices),
                _ => None,
            };
            if let Some(f) = forget {
                ui.checkbox(f, "Onayladığım cihazları da unut");
            }
            ui.horizontal(|ui| {
                close = primary(ui, no, true);
                go = secondary(ui, yes, true);
            });
        });
        if (close || go)
            && let Some(ask) = self.ask.take()
            && go
        {
            self.confirmed(ask);
        }
    }

    fn confirmed(&mut self, ask: Ask) {
        let cmd = match ask {
            Ask::Leave { conv, .. } => Cmd::Leave(conv),
            Ask::Reject { id, .. } => Cmd::Reject(id),
            Ask::Reenroll => {
                self.wiz.busy = true;
                Cmd::Reenroll {
                    code: self.wiz.code.clone(),
                    user: self.wiz.user.clone(),
                    pass: self.take_password(),
                    device: self.wiz.device.clone(),
                }
            }
            Ask::Logout { wipe: false, .. } => Cmd::Logout,
            Ask::Logout { forget_devices, .. } => Cmd::LogoutAndWipe { forget_devices },
            Ask::Wipe { forget_devices } => {
                self.wiz.busy = true;
                Cmd::Wipe { forget_devices }
            }
        };
        self.worker.send(cmd);
    }

    /// Continue what the prompt interrupted, with exactly the fingerprints that were on screen.
    fn confirm_trust(&mut self, ask: TrustAsk) {
        let approved = ask
            .pending
            .into_iter()
            .map(|(p, _)| (p.entry.device_id, p.entry.fingerprint));
        match ask.then {
            TrustFor::Post(mut m) => {
                m.approvals.extend(approved);
                self.post(m);
            }
            TrustFor::Receive { id, dir } => self.receive(id, dir, approved.collect()),
        }
    }
}

/// One device of the prompt: who, why it is asked, and its fingerprint. A device that is not what
/// it was gets a tick of its own.
fn trust_card(ui: &mut Ui, p: &PendingTrust, own: bool, ok: &mut bool) {
    let case = TrustCase::of(p);
    let who = format!("{} · {}", p.entry.display_name, p.entry.device_name);
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(RichText::new(&who).font(FontId::new(14.0, theme::bold())));
        let (l, t) = case.badge();
        badge(ui, l, t);
    });
    ui.label(logic::trust_text(p, own));
    ui.horizontal(|ui| {
        assets::show_icon(ui, "fingerprint", 18.0);
        ui.label(
            RichText::new(logic::group_fingerprint(&p.entry.fingerprint))
                .font(FontId::monospace(13.0))
                .color(INK),
        );
    });
    if let Some(old) = p.stored.as_ref().filter(|_| case == TrustCase::KeyChanged) {
        ui.label(
            RichText::new(format!("Önceki: {}", logic::group_fingerprint(old)))
                .font(FontId::monospace(12.0))
                .color(MUTED),
        );
    }
    if case.alarming() {
        ui.checkbox(ok, format!("{who}: kendisiyle konuştum, parmak izi aynı."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use guide_client::localstore::ReceiptCheck;
    use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

    fn app() -> (App, UnboundedReceiver<Cmd>) {
        let (tx, cmds) = unbounded_channel();
        let (_, rx) = std::sync::mpsc::channel();
        let app = App::with_worker(Worker { tx }, rx, "test".into(), time::UtcOffset::UTC);
        (app, cmds)
    }

    fn transfer(id: Uuid, state: &str) -> TransferView {
        serde_json::from_value(serde_json::json!({
            "transferId": id, "senderUserId": id, "senderDeviceId": id, "senderKeyVersion": 1,
            "recipientUserId": id, "recipientDeviceId": id, "recipientKeyVersion": 1,
            "sizeBytes": 1, "chunkCount": 1, "state": state, "route": "NONE", "version": 1,
            "createdAt": "2026-12-22T10:00:00Z", "expiresAt": "2026-12-23T10:00:00Z", "reason": null
        }))
        .unwrap()
    }

    fn device(name: &str, status: TrustStatus) -> PendingTrust {
        PendingTrust {
            entry: DirectoryEntry {
                user_id: Uuid::new_v4(),
                display_name: name.into(),
                device_id: Uuid::new_v4(),
                device_name: "Mac".into(),
                key_version: 1,
                sign_public_key: String::new(),
                wrap_public_key: String::new(),
                fingerprint: "yeni".into(),
            },
            status,
            stored: (status == TrustStatus::Changed).then(|| "eski".into()),
            stored_name: None,
            known_devices_of_user: 0,
            new_member: false,
        }
    }

    fn outgoing(conv: Uuid, text: &str) -> Outgoing {
        Outgoing {
            conv,
            text: text.into(),
            reply_to: None,
            file: None,
            approvals: vec![],
        }
    }

    fn message(conv: Uuid, text: &str) -> StoredMessage {
        StoredMessage {
            message_id: Uuid::new_v4(),
            conversation_id: conv,
            sender_user_id: conv,
            sender_device_id: conv,
            sent_at: "2026-12-22T10:00:00Z".into(),
            received_at: "2026-12-22T10:00:00Z".into(),
            text: text.into(),
            reply_to: None,
            transfer_ids: vec![],
            outgoing: false,
            sender_trust: SenderTrust::Known,
            delivered_devices: 0,
            recipient_devices: 0,
            read_users: 0,
            recipient_users: 0,
            sender_fingerprint: None,
        }
    }

    fn chat(conv: Uuid, title: &str, unread: u64) -> ChatSummary {
        let view = serde_json::from_value(serde_json::json!({
            "conversationId": conv, "kind": "GROUP", "title": title, "version": 1, "members": [],
            "createdAt": "2026-12-22T10:00:00Z", "lastMessageAt": null, "unread": 0
        }))
        .unwrap();
        ChatSummary {
            view,
            unread,
            last_text: None,
        }
    }

    /// Signed in, with these chats; the first one is open.
    fn signed_in(chats: Vec<ChatSummary>) -> (App, UnboundedReceiver<Cmd>) {
        let (mut a, cmds) = app();
        let me: MeView = serde_json::from_value(serde_json::json!({
            "userId": Uuid::new_v4(), "username": "baris", "displayName": "Barış", "roles": [],
            "deviceId": Uuid::new_v4(), "deviceStatus": "ACTIVE"
        }))
        .unwrap();
        let info = Info {
            profile: "test".into(),
            profile_dir: "p".into(),
            tmp_dir: "t".into(),
            tmp_bytes: 0,
            edge: "https://guide.test".into(),
            keystore: "test",
            device_id: me.device_id,
            fingerprint: Some("abcdefgh".into()),
        };
        a.title = "GUIDE".into();
        a.handle(Evt::LoggedIn(me, info));
        a.tab = Tab::Messages;
        let first = chats.first().map(|c| c.view.clone());
        a.handle(Evt::Chats(chats));
        a.chat.select(first);
        (a, cmds)
    }

    fn drain(cmds: &mut UnboundedReceiver<Cmd>) -> Vec<Cmd> {
        std::iter::from_fn(|| cmds.try_recv().ok()).collect()
    }

    /// The window without a window: what a screen reader and the keyboard meet.
    fn window(app: App) -> Harness<'static, App> {
        Harness::builder()
            .with_size(Vec2::new(1040.0, 900.0))
            .with_context_setup(theme::install)
            .build_ui_state(
                |ui, a: &mut App| {
                    let ctx = ui.ctx().clone();
                    a.tick(&ctx);
                    a.draw(ui);
                },
                app,
            )
    }

    #[test]
    fn a_draft_belongs_to_its_chat() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let (mut app, _cmds) = signed_in(vec![chat(a, "A", 0), chat(b, "B", 0)]);
        let d = app.chat.drafts.entry(a).or_default();
        d.text = "yalnız A için".into();
        d.attach = Some(("rapor.pdf".into(), 5));
        let mut w = window(app);
        w.run();
        assert_eq!(w.get_by_label("Mesaj").value().as_deref(), Some("yalnız A için"));
        assert!(w.query_by_label_contains("rapor.pdf").is_some());
        w.get_by_role_and_label(Role::Button, "B").click();
        w.run();
        assert_eq!(w.get_by_label("Mesaj").value().unwrap_or_default(), "");
        assert!(w.query_by_label_contains("rapor.pdf").is_none());
        w.get_by_role_and_label(Role::Button, "A").click();
        w.run();
        assert_eq!(w.get_by_label("Mesaj").value().as_deref(), Some("yalnız A için"));
        assert!(w.query_by_label_contains("rapor.pdf").is_some());
    }

    #[test]
    fn only_the_answer_to_a_message_ends_its_sending() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let (mut app, mut cmds) = signed_in(vec![chat(a, "A", 0), chat(b, "B", 0)]);
        let posts =
            |cmds: &mut UnboundedReceiver<Cmd>| drain(cmds).iter().filter(|c| matches!(c, Cmd::Post(_))).count();
        app.chat.drafts.entry(a).or_default().text = " selam ".into();
        app.post(outgoing(a, "selam"));
        app.handle(Evt::Error(UiError::msg("liste yenilenemedi")));
        app.post(outgoing(a, "selam"));
        assert_eq!(
            posts(&mut cmds),
            1,
            "an unrelated error must not allow a second message"
        );
        app.post(outgoing(b, "selam"));
        assert_eq!(posts(&mut cmds), 1, "another chat is free");

        app.handle(Evt::PostFailed {
            conv: b,
            err: UiError::msg("Önce giriş yapın."),
        });
        assert!(!app.chat.posting.contains_key(&b) && app.chat.posting.contains_key(&a));
        assert!(app.chat.drafts[&b].post_err.is_some());

        // Written while the message was on its way.
        app.chat.drafts.get_mut(&a).unwrap().attach = Some(("yeni.pdf".into(), 1));
        app.handle(Evt::Posted { conv: a, missed: None });
        let d = &app.chat.drafts[&a];
        assert!(d.text.is_empty() && d.attach.is_some() && app.chat.posting.is_empty());
    }

    #[test]
    fn fields_and_rows_have_names_and_work_from_the_keyboard() {
        let (mut a, _cmds) = signed_in(vec![]);
        a.tab = Tab::Send;
        a.handle(Evt::Directory(vec![
            device("Ayşe", TrustStatus::Known),
            device("Mehmet", TrustStatus::New),
        ]));
        let want = a.directory[1].entry.device_id;
        let mut w = window(a);
        w.get_by_label("Alıcı ara").focus();
        w.run();
        for _ in 0..2 {
            w.key_press(egui::Key::Tab);
            w.run();
        }
        let name = "Mehmet, Mac, İlk tanışma";
        assert!(w.get_by_label(name).is_focused());
        let part = w.get_all_by_label("Mehmet").next().unwrap();
        assert!(part.accesskit_node().parent().is_some_and(|p| hidden(p)), "read once");
        assert_eq!(w.state().selected, None);
        w.key_press(egui::Key::Enter);
        w.run();
        assert_eq!(w.state().selected, Some(want));
        assert!(w.query_by_label("Alıcının parmak izini kopyala").is_some());
        // Typing narrows the list without losing the choice.
        w.get_by_label("Alıcı ara").focus();
        w.run();
        w.get_by_label("Alıcı ara").type_text("AYŞE");
        w.run();
        assert!(w.query_by_label(name).is_none());
        assert_eq!(w.state().selected, Some(want));
    }

    #[test]
    fn a_choice_survives_a_refresh_but_its_tick_does_not_survive_another_key() {
        let (mut a, _cmds) = signed_in(vec![]);
        let list: Vec<PendingTrust> = (0..2000)
            .map(|i| {
                device(
                    &format!("{} {i}", if i % 2 == 0 { "Işıl" } else { "Ali" }),
                    TrustStatus::New,
                )
            })
            .collect();
        let text = |p: &PendingTrust| p.entry.display_name.clone();
        let (low, n) = picks(&list, "ışıl", text);
        let (up, m) = picks(&list, "IŞIL", text);
        assert_eq!((n, m, low.len()), (1000, 1000, PICK_ROWS));
        assert!(low.iter().zip(&up).all(|(x, y)| x.entry.device_id == y.entry.device_id));

        let id = list[7].entry.device_id;
        a.handle(Evt::Directory(list.clone()));
        a.selected = Some(id);
        a.trust_ok = true;
        let mut moved = list.clone();
        moved.reverse();
        a.handle(Evt::Directory(moved));
        assert_eq!((a.selected, a.trust_ok), (Some(id), true));
        let mut other = list.clone();
        other[7].entry.fingerprint = "baska".into();
        a.handle(Evt::Directory(other));
        assert_eq!((a.selected, a.trust_ok), (Some(id), false));
        a.handle(Evt::Directory(list.clone()));
        a.trust_ok = true;
        let mut other = list;
        other[7].entry.display_name = "Başkası".into();
        a.handle(Evt::Directory(other));
        assert!(!a.trust_ok, "the tick was for the person shown");
        a.handle(Evt::Directory(vec![]));
        assert_eq!(a.selected, None);
    }

    #[test]
    fn nothing_final_happens_before_the_users_word() {
        let conv = Uuid::new_v4();
        let (mut a, mut cmds) = signed_in(vec![chat(conv, "Bütçe", 0)]);
        let id = Uuid::new_v4();
        a.handle(Evt::Lists {
            inbox: vec![transfer(id, "QUEUED")],
            senders: HashMap::from([(id, SenderTrust::New)]),
            outbox: vec![],
            journal: vec![],
        });
        let mut w = window(a);
        w.run();
        drain(&mut cmds);

        w.get_by_label("Gruptan ayrıl").click();
        w.run();
        assert!(w.query_by_label_contains("“Bütçe” grubundan ayrılırsanız").is_some());
        assert!(drain(&mut cmds).is_empty());
        w.get_by_label("Grupta kal").click();
        w.run();
        assert!(drain(&mut cmds).is_empty() && w.state().ask.is_none());

        w.state_mut().tab = Tab::Inbox;
        w.run();
        assert!(w.query_by_label("Gönderen onaylanmadı").is_some());
        w.get_by_label("Reddet").click();
        w.run();
        assert!(drain(&mut cmds).is_empty());
        // The one in the dialog is drawn last.
        w.get_all_by_label("Reddet").last().unwrap().click();
        w.run();
        assert!(matches!(drain(&mut cmds)[..], [Cmd::Reject(x)] if x == id));

        w.state_mut().tab = Tab::Settings;
        w.run();
        w.get_by_label("Çıkış yap").click();
        w.run();
        w.get_by_label("Bu cihazdaki mesajları da sil").click();
        w.run();
        assert!(drain(&mut cmds).is_empty());
        w.get_all_by_label("Çıkış yap")
            .rfind(|n| n.accesskit_node().role() == Role::Button)
            .unwrap()
            .click();
        w.run();
        assert!(matches!(
            drain(&mut cmds)[..],
            [Cmd::LogoutAndWipe { forget_devices: false }]
        ));
    }

    #[test]
    fn a_new_message_stays_unread_until_the_window_is_looked_at() {
        let conv = Uuid::new_v4();
        let (a, mut cmds) = signed_in(vec![chat(conv, "Bütçe", 0)]);
        let mut w = window(a);
        let look = |w: &mut Harness<'static, App>, on: bool| {
            let i = w.input_mut();
            i.focused = on;
            i.viewports.entry(i.viewport_id).or_default().focused = Some(on);
            w.run();
        };
        look(&mut w, false);
        drain(&mut cmds);
        let a = w.state_mut();
        a.handle(Evt::Chats(vec![chat(conv, "Bütçe", 1)]));
        a.handle(Evt::Chat {
            view: chat(conv, "Bütçe", 0).view,
            messages: vec![message(conv, "yeni")],
        });
        w.step();
        assert!(drain(&mut cmds).is_empty(), "nothing is reported as read");
        let sent = &w.output().viewport_output[&egui::ViewportId::ROOT].commands;
        assert!(
            sent.iter()
                .any(|c| matches!(c, egui::ViewportCommand::Title(t) if t == "(1) GUIDE"))
        );
        let calls = |c: &[egui::ViewportCommand]| {
            c.iter()
                .filter(|c| matches!(c, egui::ViewportCommand::RequestUserAttention(_)))
                .count()
        };
        assert_eq!(calls(sent), 1);
        w.step();
        let sent = &w.output().viewport_output[&egui::ViewportId::ROOT].commands;
        assert_eq!(calls(sent), 0, "called once, not every frame");
        assert_eq!(w.state().chat.list[0].unread, 1);
        look(&mut w, true);
        assert!(matches!(drain(&mut cmds)[..], [Cmd::MarkRead(c)] if c == conv));
        assert_eq!(
            (w.state().chat.list[0].unread, w.state().shown_title.as_str()),
            (0, "GUIDE")
        );
    }

    #[test]
    fn receipts_and_the_periodic_refresh_stay_quiet() {
        let conv = Uuid::new_v4();
        let (mut a, mut cmds) = signed_in(vec![chat(conv, "Bütçe", 0)]);
        drain(&mut cmds);
        a.handle(Evt::Progress(Progress::ReceiptsChanged { conversation_id: conv }));
        assert!(matches!(drain(&mut cmds)[..], [Cmd::ShowLocal(c)] if c == conv));
        a.handle(Evt::ChatLocal {
            conv,
            messages: vec![message(conv, "bir")],
        });
        assert!(a.chat.view.is_some() && a.chat.messages.len() == 1);
        a.handle(Evt::RefreshFailed);
        assert!(a.banner.is_none());
        assert_eq!(a.live_state().1, "Listeler yenilenemiyor");
        a.handle(Evt::Lists {
            inbox: vec![],
            senders: HashMap::new(),
            outbox: vec![],
            journal: vec![],
        });
        assert_eq!(a.live_state().1, "Bağlı");
    }

    #[test]
    fn a_long_chat_draws_its_end_first() {
        let conv = Uuid::new_v4();
        let (mut a, _cmds) = signed_in(vec![chat(conv, "Bütçe", 0)]);
        let mut all: Vec<StoredMessage> = (0..50_000).map(|i| message(conv, &format!("ileti {i}"))).collect();
        all[49_999].reply_to = Some(all[3].message_id);
        a.handle(Evt::ChatLocal { conv, messages: all });
        let mut w = window(a);
        w.run();
        let rows = |w: &Harness<'static, App>| w.query_all_by_label_contains("Yanıtla: ileti").count();
        assert_eq!(rows(&w), MESSAGE_PAGE);
        assert!(w.query_by_label("ileti 49999").is_some());
        assert!(
            w.query_by_label_contains("ileti 3").is_some(),
            "the quoted one is not drawn itself"
        );
        let place = |w: &Harness<'static, App>| w.get_by_label("ileti 49800").rect().top();
        w.get_by_label("Öncekileri göster").scroll_to_me();
        w.run();
        let before = place(&w);
        w.get_by_label("Öncekileri göster").click();
        w.run();
        assert_eq!(rows(&w), 2 * MESSAGE_PAGE);
        assert!((place(&w) - before).abs() < 40.0, "{before} {}", place(&w));
    }

    #[test]
    fn an_expired_device_is_led_to_a_new_enrollment() {
        let (mut a, mut cmds) = app();
        a.handle(Evt::Step {
            step: Step::Login,
            csr: None,
            username: Some("ayse".into()),
            fingerprint: None,
            cert_expired: true,
            has_messages: false,
        });
        a.wiz.code = "ABCD-EFGH".into();
        a.wiz.pass = Zeroizing::new("parola".into());
        let mut w = window(a);
        w.run();
        w.get_by_label("Bu cihazı yeniden kaydet…").click();
        w.run();
        w.get_by_label("Yeniden kaydet…").click();
        w.run();
        assert!(drain(&mut cmds).is_empty(), "the keys go only after the explanation");
        w.get_by_label("Yeniden kaydet").click();
        w.run();
        let sent = drain(&mut cmds);
        let [Cmd::Reenroll { user, pass, .. }] = &sent[..] else {
            panic!("yeniden kayıt istenmedi")
        };
        assert_eq!((user.as_str(), pass.as_str()), ("ayse", "parola"));
        assert!(w.state().wiz.pass.is_empty(), "the form keeps no password");
        w.state_mut().handle(Evt::Step {
            step: Step::Awaiting,
            csr: None,
            username: None,
            fingerprint: None,
            cert_expired: false,
            has_messages: true,
        });
        assert!(!w.state().wiz.reenroll && !w.state().wiz.locked_out);
        // Revoked while signed in: said at the next login screen.
        w.state_mut().handle(Evt::WatchEnded(Some(UiError {
            code: "certificate_revoked".into(),
            ..UiError::msg("x")
        })));
        w.state_mut().handle(Evt::LoggedOut);
        assert!(w.state().wiz.locked_out);
    }

    /// Enrolling as someone else is refused while they are there.
    #[test]
    fn old_messages_can_be_erased_before_an_enrollment() {
        let (mut a, mut cmds) = app();
        a.handle(Evt::Step {
            step: Step::Enroll,
            csr: None,
            username: Some("ayse".into()),
            fingerprint: None,
            cert_expired: false,
            has_messages: true,
        });
        let mut w = window(a);
        w.run();
        w.get_by_label("Bu cihazdaki mesajları sil…").click();
        w.run();
        w.get_by_label("Mesajları sil").click();
        w.run();
        assert!(matches!(drain(&mut cmds)[..], [Cmd::Wipe { forget_devices: false }]));
    }

    #[test]
    fn the_stored_chats_do_not_replace_a_session() {
        let conv = Uuid::new_v4();
        let (mut a, _cmds) = signed_in(vec![chat(conv, "Bütçe", 0)]);
        // The answer to a click made while the login was still under way.
        a.handle(Evt::Offline {
            chats: vec![],
            reason: "bağlı değil".into(),
        });
        assert!(a.chat.offline.is_none() && a.chat.list.len() == 1);
    }

    #[test]
    fn a_stopped_upload_is_not_sent_a_second_time() {
        let (mut a, _cmds) = signed_in(vec![]);
        a.tab = Tab::Outbox;
        let id = Uuid::new_v4();
        a.handle(Evt::Lists {
            inbox: vec![],
            senders: HashMap::new(),
            outbox: vec![transfer(id, "UPLOADING")],
            journal: vec![],
        });
        let r = a.out_row(id);
        r.path = Some("rapor.pdf".into());
        r.state = Some(TransferState::Uploading);
        // The client finishes this one itself on the next connection.
        r.local_err = Some(UiError::msg("Bu ağdan erişime izin yok."));
        let mut w = window(a);
        w.run();
        assert!(w.query_by_label("Yeni gönderim").is_none());
        assert!(w.query_by_label("İptal et").is_some());
    }

    #[test]
    fn a_signed_in_password_is_not_kept() {
        let (mut a, mut cmds) = app();
        a.wiz.user = "ayse".into();
        a.wiz.pass = Zeroizing::new("parola".into());
        a.login();
        assert!(matches!(&drain(&mut cmds)[..], [Cmd::Login { pass, .. }] if pass.as_str() == "parola"));
        assert!(a.wiz.pass.is_empty() && a.forget_typed);
    }

    #[derive(Debug)]
    struct DroppedPath(PathBuf);
    impl egui::DroppedFile for DroppedPath {
        fn path(&self) -> &std::path::Path {
            &self.0
        }
        fn bytes(&self) -> Result<Vec<u8>, String> {
            std::fs::read(&self.0).map_err(|e| e.to_string())
        }
    }

    #[test]
    fn only_a_published_file_can_be_shown_in_its_folder() {
        use guide_client::journal::Stage;
        let entry = |stage| -> JournalEntry {
            serde_json::from_value(serde_json::json!({
                "transferId": Uuid::new_v4(),
                "destDir": "/yok",
                "stage": stage,
                "envelopeHash": "",
                "fileName": "rapor.pdf",
                "finalPath": "/yok/rapor.pdf",
                "updatedAt": "2026-12-22T10:00:00Z",
            }))
            .unwrap()
        };
        let (mut a, _cmds) = signed_in(vec![]);
        a.tab = Tab::Inbox;
        a.journal = vec![entry(Stage::Verified)];
        let mut w = window(a);
        assert!(w.query_by_label("Klasörde göster").is_none());
        w.state_mut().journal = vec![entry(Stage::ReceiptSent)];
        w.run();
        w.get_by_label("Klasörde göster").click();
        w.run();
        assert!(w.query_by_label_contains("Dosya artık bu klasörde değil").is_some());
    }

    #[test]
    fn several_dropped_files_are_not_silently_reduced_to_one() {
        let dir = std::env::temp_dir().join(format!("guide-desktop-drop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = ["bir.txt", "iki.txt"].map(|n| dir.join(n));
        files.iter().for_each(|f| std::fs::write(f, "x").unwrap());
        let conv = Uuid::new_v4();
        let (mut a, _cmds) = signed_in(vec![chat(conv, "Bütçe", 0)]);
        a.tab = Tab::Send;
        let mut w = window(a);
        for tab in [Tab::Send, Tab::Messages] {
            w.state_mut().tab = tab;
            w.run();
            w.input_mut().dropped_files = files
                .iter()
                .map(|f| std::sync::Arc::new(DroppedPath(f.clone())) as egui::DroppedFileHandle)
                .collect();
            w.step();
            w.run();
            assert!(
                w.query_by_label_contains("2 dosya bırakıldı, yalnız ilki alındı")
                    .is_some()
            );
        }
        assert_eq!(w.state().file.as_ref().map(|f| &f.0), Some(&files[0]));
        assert_eq!(
            w.state().chat.drafts[&conv].attach.as_ref().map(|f| &f.0),
            Some(&files[0])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn messages_that_are_not_shown_are_mentioned_once() {
        let (mut a, _cmds) = signed_in(vec![]);
        a.handle(Evt::HiddenMessages { failed: 2, newer: 0 });
        let mut w = window(a);
        w.run();
        assert!(w.query_by_label_contains("2 mesaj doğrulanamadığı").is_some());
        w.get_by_label("Gösterilmeyen mesaj notunu kapat").click();
        w.run();
        w.state_mut().handle(Evt::HiddenMessages { failed: 2, newer: 0 });
        w.run();
        assert!(w.query_by_label_contains("doğrulanamadığı").is_none());
        w.state_mut().handle(Evt::HiddenMessages { failed: 3, newer: 0 });
        w.run();
        assert!(w.query_by_label_contains("3 mesaj doğrulanamadığı").is_some());
    }

    #[test]
    fn an_unchecked_receipt_is_not_shown_as_delivered() {
        let (mut a, _cmds) = signed_in(vec![]);
        a.tab = Tab::Outbox;
        let id = Uuid::new_v4();
        a.handle(Evt::Lists {
            inbox: vec![],
            senders: HashMap::new(),
            outbox: vec![transfer(id, "DELIVERED")],
            journal: vec![],
        });
        let mut w = window(a);
        w.run();
        assert!(w.query_by_label("Teslim edildi").is_none());
        let mut m = TransferMeta::new(
            id,
            guide_client::localstore::LocalDirection::Out,
            "rapor.pdf".into(),
            "2026-12-22T10:00:00Z".into(),
        );
        m.receipt = Some(ReceiptCheck::Verified);
        w.state_mut().handle(Evt::TransferMeta(vec![m]));
        w.run();
        assert!(w.query_by_label("Teslim edildi").is_some());
    }

    /// Hidden itself or below something hidden.
    fn hidden(n: egui_kittest::kittest::AccessKitNode<'_>) -> bool {
        n.is_hidden() || n.parent().is_some_and(hidden)
    }

    /// What the sources put on screen, line by line, without the tests.
    fn shown_texts() -> Vec<(String, String)> {
        let mut all = vec![];
        for (file, src) in [
            ("app.rs", include_str!("app.rs")),
            ("logic.rs", include_str!("logic.rs")),
            ("worker.rs", include_str!("worker.rs")),
        ] {
            for (n, line) in src.lines().enumerate() {
                if line.starts_with("mod tests") {
                    break;
                }
                let at = format!("{file}:{}", n + 1);
                all.extend(line.split('"').skip(1).step_by(2).map(|t| (at.clone(), t.to_owned())));
            }
        }
        all
    }

    /// The people who use this do not know what an edge is.
    #[test]
    fn the_word_edge_is_not_shown() {
        for (at, text) in shown_texts() {
            for word in text.split(|c: char| !c.is_alphanumeric()) {
                assert_ne!(word.to_lowercase(), "edge", "{at}");
            }
        }
    }

    /// A character the embedded fonts lack would be an empty box.
    #[test]
    fn every_character_can_be_drawn() {
        let chars: std::collections::BTreeSet<char> = shown_texts()
            .iter()
            .flat_map(|(_, t)| t.chars())
            .filter(|c| !c.is_ascii() && !('\u{300}'..='\u{36f}').contains(c))
            .collect();
        let text: String = chars.into_iter().collect();
        assert!(text.contains('ş'));
        // The harness refuses to draw a missing glyph.
        let mut w = Harness::builder().with_context_setup(theme::install).build_ui(|ui| {
            ui.label(&text);
        });
        w.run();
    }

    #[test]
    fn logout_leaves_nothing_of_the_previous_user() {
        let (mut a, _cmds) = app();
        let id = Uuid::new_v4();
        let view = transfer(id, "QUEUED");
        a.handle(Evt::Lists {
            inbox: vec![view.clone()],
            senders: HashMap::from([(id, SenderTrust::New)]),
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
        a.chat.drafts.entry(id).or_default().text = "gizli".into();
        a.post(outgoing(id, "gizli"));
        a.handle(Evt::LoggedOut);
        assert!(a.chat.drafts.is_empty() && a.chat.posting.is_empty() && a.senders.is_empty());
        assert!(a.inbox.is_empty() && a.outbox.is_empty() && a.outs.is_empty());
        assert!(a.receiving.is_empty() && a.receive_result.is_empty());
        assert!(a.health.is_none() && a.file.is_none());
        assert_eq!(a.unfinished(), 0);
    }

    #[test]
    fn an_unconfirmed_sender_is_asked_about_before_the_file_is_received() {
        let (mut a, mut cmds) = signed_in(vec![]);
        a.tab = Tab::Inbox;
        drain(&mut cmds);
        let id = Uuid::new_v4();
        let ask = |a: &mut App, status| {
            let pending = device("Ayşe", status);
            let device = pending.entry.device_id;
            a.receiving.insert(id, (0, 1, Meter::default()));
            a.handle(Evt::SenderCheck {
                id,
                dir: "indirilenler".into(),
                pending,
            });
            assert!(a.receiving.is_empty());
            device
        };
        let first = ask(&mut a, TrustStatus::New);
        let mut w = window(a);
        w.run();
        assert!(w.query_by_label_contains("ilk kez karşılaşıyorsunuz").is_some());
        w.get_by_label("Onayla ve al").click();
        w.run();
        assert!(drain(&mut cmds).is_empty(), "nothing continues without the comparison");
        w.get_by_label_contains("karşılaştırdım, aynı").click();
        w.run();
        w.get_by_label("Onayla ve al").click();
        w.run();
        let got = drain(&mut cmds);
        let [Cmd::Receive { id: got, approvals, .. }] = &got[..] else {
            panic!("alım sürmedi")
        };
        assert_eq!((got, approvals), (&id, &vec![(first, "yeni".to_owned())]));

        // "Alma" leaves the file where it is: nothing is rejected.
        ask(w.state_mut(), TrustStatus::Changed);
        w.run();
        w.get_by_label("Alma").click();
        w.run();
        assert!(drain(&mut cmds).is_empty() && w.state().trust.is_empty());
        ask(w.state_mut(), TrustStatus::New);
        w.state_mut().handle(Evt::LoggedOut);
        assert!(w.state().trust.is_empty());
    }

    #[test]
    fn a_changed_fingerprint_needs_a_tick_of_its_own() {
        let mut ask = TrustAsk::new(
            TrustFor::Post(outgoing(Uuid::new_v4(), "x")),
            vec![
                device("Ayşe", TrustStatus::New),
                device("Ali", TrustStatus::Changed),
                device("Can", TrustStatus::Changed),
            ],
        );
        ask.rest = true;
        ask.pending[1].1 = true;
        assert!(ask.alarming() && !ask.ready());
        ask.pending[2].1 = true;
        assert!(ask.ready());
        ask.rest = false;
        assert!(!ask.ready());
    }

    #[test]
    fn a_partly_shared_file_names_the_missed_devices() {
        let (mut a, _cmds) = app();
        let conv = Uuid::new_v4();
        a.post(outgoing(conv, "x"));
        a.handle(Evt::Posted {
            conv,
            missed: Some("Ayşe (Telefon)".into()),
        });
        assert!(a.chat.posting.is_empty());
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
