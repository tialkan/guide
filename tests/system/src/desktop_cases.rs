//! D01 — GUI arm of K3/T03: two `guide-desktop` workers (the exact `Cmd`/`Evt` layer the egui
//! screens use, without drawing) against a real edge process. Key stores are the test-only
//! [`crate::keystore::FileKeyStore`], injected through the `test-harness` feature of
//! guide-desktop (the release binary cannot select it).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use guide_client::{Profile, TrustDecision};
use guide_contracts::TransferState;
use guide_desktop::logic;
use guide_desktop::worker::{Cmd, Evt, Outgoing, Step, Worker};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::admin::Admin;
use crate::disk::DiskImage;
use crate::edge::Edge;
use crate::evidence::CaseReport;
use crate::member;
use crate::util::write_synthetic;
use crate::{Ctx, R};

const WAIT: Duration = Duration::from_secs(60);

/// One desktop worker plus its event stream; every event is logged for the evidence file.
struct Desk {
    name: String,
    w: Worker,
    rx: Receiver<Evt>,
    log: Vec<String>,
    t0: Instant,
}

fn describe(e: &Evt) -> String {
    match e {
        Evt::ProfileInUse(e) => format!("ProfileInUse({})", e.code),
        Evt::SenderCheck { id, pending, .. } => {
            format!("SenderCheck({id}, {} {:?})", pending.entry.device_name, pending.status)
        }
        Evt::KeyStoreMissing(m) => format!("KeyStoreMissing({m})"),
        Evt::Step {
            step,
            csr,
            username,
            fingerprint,
            ..
        } => {
            format!(
                "Step {{ step: {step:?}, csr: {}, username: {username:?}, fingerprint: {fingerprint:?} }}",
                csr.is_some()
            )
        }
        Evt::CsrReady(p) => format!("CsrReady({})", p.display()),
        Evt::CertImported(f) => format!("CertImported({f})"),
        Evt::Enrolled { fingerprint } => format!("Enrolled {{ fingerprint: {fingerprint:?} }}"),
        Evt::Pending { fingerprint } => format!("Pending {{ fingerprint: {fingerprint:?} }}"),
        Evt::Approved { cert_fingerprint } => format!("Approved {{ cert_fingerprint: {cert_fingerprint:?} }}"),
        Evt::Rejected => "Rejected".into(),
        Evt::PollUnavailable => "PollUnavailable".into(),
        Evt::LoggedIn(me, info) => format!(
            "LoggedIn {{ user: {}, device: {:?}, keystore: {} }}",
            me.username, info.device_id, info.keystore
        ),
        Evt::LoggedOut => "LoggedOut".into(),
        Evt::LogoutUnconfirmed => "LogoutUnconfirmed".into(),
        Evt::Wiped => "Wiped".into(),
        Evt::RefreshFailed => "RefreshFailed".into(),
        Evt::HiddenMessages { failed, newer } => format!("HiddenMessages {{ failed: {failed}, newer: {newer} }}"),
        Evt::ReadReceipts(s) => format!("ReadReceipts({s:?})"),
        Evt::Directory(v) => format!(
            "Directory({:?})",
            v.iter()
                .map(|p| format!("{}/{} {:?}", p.entry.display_name, p.entry.device_name, p.status))
                .collect::<Vec<_>>()
        ),
        Evt::Lists {
            inbox, outbox, journal, ..
        } => format!(
            "Lists {{ inbox: {:?}, outbox: {:?}, journal: {} }}",
            inbox
                .iter()
                .map(|t| format!("{} {:?}", t.transfer_id, t.state))
                .collect::<Vec<_>>(),
            outbox
                .iter()
                .map(|t| format!("{} {:?}", t.transfer_id, t.state))
                .collect::<Vec<_>>(),
            journal.len()
        ),
        Evt::SendDone { result, .. } => match result {
            Ok(v) => format!("SendDone(Ok {} {:?} {:?})", v.transfer_id, v.state, v.route),
            Err(e) => format!("SendDone(Err {} {})", e.code, e.detail),
        },
        Evt::Updated(v) => format!("Updated({} {:?})", v.transfer_id, v.state),
        Evt::Received { id, path, status, .. } => format!("Received {{ {id}, {}, {status} }}", path.display()),
        Evt::ReceiveFailed { id, err } => format!("ReceiveFailed {{ {id}, {} {} }}", err.code, err.detail),
        Evt::Health(r) => format!("Health({:?})", r.as_ref().map_err(|e| e.code.clone())),
        Evt::Progress(p) => format!("Progress({p:?})"),
        Evt::WatchEnded(e) => format!("WatchEnded({:?})", e.as_ref().map(|e| e.code.clone())),
        Evt::Error(e) => format!("Error({} {:?}: {})", e.code, e.status, e.detail),
        Evt::TransferMeta(v) => format!("TransferMeta({} kayıt)", v.len()),
        Evt::Offline { chats, .. } => format!("Offline({} sohbet)", chats.len()),
        Evt::Chats(c) => format!(
            "Chats({:?})",
            c.iter()
                .map(|c| (c.view.conversation_id, c.unread, c.last_text.clone()))
                .collect::<Vec<_>>()
        ),
        Evt::Chat { view, messages } => format!(
            "Chat {{ {} {:?}, mesajlar: {:?} }}",
            view.conversation_id,
            view.kind,
            messages.iter().map(|m| m.text.clone()).collect::<Vec<_>>()
        ),
        Evt::ChatLocal { conv, messages } => format!("ChatLocal({conv}, {})", messages.len()),
        Evt::ChatCreated(v) => format!("ChatCreated({} {:?})", v.conversation_id, v.kind),
        Evt::TrustNeeded { pending, .. } => format!(
            "TrustNeeded({:?})",
            pending
                .iter()
                .map(|p| (p.entry.device_name.clone(), p.status))
                .collect::<Vec<_>>()
        ),
        Evt::Posted { conv, .. } => format!("Posted({conv})"),
        Evt::PostFailed { conv, err } => format!("PostFailed({conv} {} {})", err.code, err.detail),
        Evt::Left(c) => format!("Left({c})"),
    }
}

impl Desk {
    fn spawn(clients: &Path, name: &str, t0: Instant) -> R<Self> {
        let profile = Profile::open_in(clients, name).map_err(|e| e.to_string())?;
        let store = member::store_for(clients, name)?;
        let (tx, rx) = channel();
        let w = Worker::spawn_with_store(profile, store, tx, Arc::new(|| {}));
        Ok(Self {
            name: name.into(),
            w,
            rx,
            log: vec![],
            t0,
        })
    }
    fn send(&mut self, label: &str, c: Cmd) {
        self.log.push(format!(
            "{:>7} ms  {} → Cmd::{label}",
            self.t0.elapsed().as_millis(),
            self.name
        ));
        self.w.send(c);
    }
    /// Next events until `f` returns Some; errors (other than those `f` accepts) abort.
    async fn until<T>(&mut self, what: &str, mut f: impl FnMut(&Evt) -> Option<T>) -> R<T> {
        let deadline = Instant::now() + WAIT;
        loop {
            match self.rx.try_recv() {
                Ok(e) => {
                    self.log.push(format!(
                        "{:>7} ms  {} ← {}",
                        self.t0.elapsed().as_millis(),
                        self.name,
                        describe(&e)
                    ));
                    if let Some(v) = f(&e) {
                        return Ok(v);
                    }
                    if let Evt::Error(err) | Evt::PostFailed { err, .. } | Evt::ReceiveFailed { err, .. } = &e {
                        return Err(format!(
                            "{}: {what} beklenirken hata: {} {}",
                            self.name, err.code, err.detail
                        ));
                    }
                }
                Err(_) if Instant::now() > deadline => return Err(format!("{}: {what} zaman aşımı", self.name)),
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }
}

struct Creds {
    user_id: Uuid,
    pass: String,
}

/// First-run wizard exactly as the egui screens drive it: Institution → Enroll (CSR) → Awaiting
/// (poll; admin compares fingerprint and approves) → Login.
async fn wizard(rep: &mut CaseReport, d: &mut Desk, edge: &Edge, admin: &Admin) -> R<Creds> {
    let name = d.name.clone();
    let st = d
        .until("ilk adım", |e| {
            if let Evt::Step { step, .. } = e {
                Some(*step)
            } else {
                None
            }
        })
        .await?;
    rep.eq(
        &format!("{name}: sihirbaz başlangıcı (boş profil)"),
        Step::Institution,
        st,
    );
    d.send(
        "Init",
        Cmd::Init {
            edge: edge.url(),
            ca: edge.ca_cert(),
        },
    );
    let st = d
        .until("adım 2", |e| {
            if let Evt::Step { step, .. } = e {
                Some(*step)
            } else {
                None
            }
        })
        .await?;
    rep.eq(&format!("{name}: kurum adresi + CA → kayıt adımı"), Step::Enroll, st);

    let pass = crate::util::random_secret();
    let user_id = admin.create_user(&name, &pass).await?;
    let code = admin.enrollment_code(&user_id).await?;
    rep.check(
        &format!("{name}: logic::validate_enroll (sihirbaz alan denetimi)"),
        "Ok",
        format!("{:?}", logic::validate_enroll(&code, &name, &pass)),
        logic::validate_enroll(&code, &name, &pass).is_ok(),
    );
    d.send(
        "EnrollCsr",
        Cmd::EnrollCsr {
            code,
            user: name.clone(),
            pass: Zeroizing::new(pass.clone()),
            device: format!("{name}-masaustu"),
        },
    );
    let shown = d
        .until("Enrolled", |e| {
            if let Evt::Enrolled { fingerprint } = e {
                Some(fingerprint.clone())
            } else {
                None
            }
        })
        .await?;
    let st = d
        .until("adım 3", |e| {
            if let Evt::Step { step, .. } = e {
                Some(*step)
            } else {
                None
            }
        })
        .await?;
    rep.eq(&format!("{name}: CSR kaydı → onay bekleniyor"), Step::Awaiting, st);
    d.send("Poll", Cmd::Poll);
    let pending_fp = d
        .until("Pending", |e| {
            if let Evt::Pending { fingerprint } = e {
                Some(fingerprint.clone())
            } else {
                None
            }
        })
        .await?;
    let device = Profile::open_in(&member::clients_root(edge_root_parent(edge)), &name)
        .ok()
        .and_then(|p| p.load_config().ok())
        .and_then(|c| c.device_id)
        .ok_or("config.json cihaz kimliği yok")?;
    let listed = admin.device_fingerprint(&device.to_string()).await?;
    let ok = shown.as_deref() == Some(listed.as_str()) && pending_fp.as_deref() == Some(listed.as_str());
    rep.check(
        &format!("{name}: bekleme ekranı izi = panel izi (yönetici karşılaştırır)"),
        &listed,
        format!("{shown:?} / {pending_fp:?} ({})", logic::group_fingerprint(&listed)),
        ok,
    );
    admin.approve(&device.to_string()).await?;
    d.send("Poll", Cmd::Poll);
    let cfp = d
        .until("Approved", |e| {
            if let Evt::Approved { cert_fingerprint } = e {
                Some(cert_fingerprint.clone())
            } else {
                None
            }
        })
        .await?;
    rep.check(
        &format!("{name}: onay → sertifika kuruldu"),
        "sertifika parmak izi",
        format!("{cfp:?}"),
        cfp.is_some(),
    );
    let st = d
        .until("adım 5", |e| {
            if let Evt::Step { step, .. } = e {
                Some(*step)
            } else {
                None
            }
        })
        .await?;
    rep.eq(&format!("{name}: onay sonrası giriş adımı"), Step::Login, st);
    d.send(
        "Login",
        Cmd::Login {
            user: name.clone(),
            pass: Zeroizing::new(pass.clone()),
        },
    );
    let (user, dev, ks) = d
        .until("LoggedIn", |e| {
            if let Evt::LoggedIn(me, i) = e {
                Some((me.username.clone(), i.device_id, i.keystore))
            } else {
                None
            }
        })
        .await?;
    rep.check(
        &format!("{name}: giriş (/me)"),
        format!("{name} {device}"),
        format!("{user} {dev:?} [{ks}]"),
        user == name && dev == Some(device),
    );
    rep.steps.push(format!(
        "{name}: sihirbaz Institution→Enroll→Awaiting→(yönetici onayı)→Login→giriş tamam"
    ));
    Ok(Creds {
        user_id: user_id.parse().ctx("uuid")?,
        pass,
    })
}

/// Clients live next to the edge root on the disk image (`<mount>/clients`).
fn edge_root_parent(edge: &Edge) -> &Path {
    edge.root.parent().unwrap_or(&edge.root)
}

pub async fn d01(rep: &mut CaseReport) -> R<()> {
    let disk = DiskImage::create_sized(&format!("a8-D01-{}", std::process::id()), "2g")?;
    rep.steps.push(format!(
        "disk imajı: {} → {}",
        disk.image.display(),
        disk.mount.display()
    ));
    let res = d01_in(rep, &disk).await;
    drop(disk);
    res
}

async fn d01_in(rep: &mut CaseReport, disk: &DiskImage) -> R<()> {
    let mut edge = Edge::new(&disk.path().join("edge"))?;
    edge.evidence_dir = Some(rep.dir.clone());
    rep.environment = json!({"edgeBinary": edge.bin, "edgeBinarySha256": edge.bin_sha256, "edgeUrl": edge.url(), "mount": disk.mount,
        "keyStore": "tests/system FileKeyStore (guide-desktop feature test-harness)", "ui": "yok — worker katmanı (Cmd/Evt) doğrudan sürüldü"});
    edge.setup()?;
    edge.start().await?;
    let admin = Admin::login(&edge).await?;
    let clients = member::clients_root(disk.path());
    std::fs::create_dir_all(&clients).ctx("clients")?;
    let t0 = Instant::now();
    let mut alice = Desk::spawn(&clients, "alice", t0)?;
    let mut bob = Desk::spawn(&clients, "bob", t0)?;
    let res = flow(rep, &edge, &admin, &clients, &mut alice, &mut bob).await;
    // Event stream evidence, written even on failure.
    let mut all = alice.log.clone();
    all.extend(bob.log.iter().cloned());
    all.sort_by_key(|l| {
        l.trim_start()
            .split(' ')
            .next()
            .and_then(|n| n.parse::<u128>().ok())
            .unwrap_or(0)
    });
    std::fs::create_dir_all(&rep.dir).ctx("kanıt dizini")?;
    let path = rep.dir.join("D01-desktop-events.log");
    std::fs::write(&path, all.join("\n") + "\n").ctx("olay günlüğü")?;
    rep.steps
        .push(format!("olay akışı ({} satır): {}", all.len(), path.display()));
    res
}

async fn flow(
    rep: &mut CaseReport,
    edge: &Edge,
    admin: &Admin,
    clients: &Path,
    alice: &mut Desk,
    bob: &mut Desk,
) -> R<()> {
    let _ = clients;
    let a = wizard(rep, alice, edge, admin).await?;
    let b = wizard(rep, bob, edge, admin).await?;
    let _ = (&a.pass, &b.pass);

    // ---- file: alice → bob through the "Gönder" screen commands
    let work = edge_root_parent(edge).join("d01");
    std::fs::create_dir_all(work.join("in")).ctx("dizin")?;
    let src: PathBuf = work.join("rapor ğüşiöç 3MB.bin");
    write_synthetic(&src, 0xD01, 3 * 1024 * 1024 + 17)?;
    rep.check(
        "logic::validate_source (gönderilecek dosya)",
        "Ok",
        format!("{:?}", logic::validate_source(&src)),
        logic::validate_source(&src).is_ok(),
    );
    alice.send("Directory", Cmd::Directory);
    let entry = alice
        .until("dizin", |e| {
            if let Evt::Directory(v) = e {
                Some(v.iter().map(|p| &p.entry).find(|d| d.user_id == b.user_id).cloned())
            } else {
                None
            }
        })
        .await?
        .ok_or("dizinde bob yok")?;
    alice.send(
        "Send",
        Cmd::Send {
            entry,
            decision: TrustDecision {
                accept_new: true,
                accept_changed: false,
            },
            path: src.clone(),
        },
    );
    let mut progress = 0usize;
    let sent = alice
        .until("SendDone", |e| match e {
            Evt::Progress(_) => {
                progress += 1;
                None
            }
            Evt::SendDone { result, .. } => Some(result.clone()),
            _ => None,
        })
        .await?
        .map_err(|e| format!("gönderim: {} {}", e.code, e.detail))?;
    rep.check(
        "alice: Send → ilerleme olayları",
        "≥1 Progress",
        progress,
        progress >= 1,
    );
    let tid = sent.transfer_id;
    let label_before = logic::state_label(sent.state).0;
    rep.check(
        "alice: makbuzdan önce durum etiketi 'Teslim edildi' DEĞİL",
        "≠ Teslim edildi",
        format!("{:?} → {label_before}", sent.state),
        label_before != "Teslim edildi",
    );

    // Lists from the login-time refresh may still be queued: refresh until the row shows up.
    let mut seen = None;
    let deadline = Instant::now() + WAIT;
    while seen.is_none() && Instant::now() < deadline {
        bob.send("Refresh", Cmd::Refresh);
        seen = bob
            .until("gelen kutusu", |e| {
                if let Evt::Lists { inbox, .. } = e {
                    Some(inbox.iter().find(|t| t.transfer_id == tid).map(|t| t.state))
                } else {
                    None
                }
            })
            .await?;
    }
    rep.check(
        "bob: gelen kutusunda aktarım görünür",
        tid.to_string(),
        format!("{seen:?}"),
        seen.is_some(),
    );
    let target = work.join("in");
    bob.send(
        "Receive",
        Cmd::Receive {
            id: tid,
            dir: target.clone(),
            approvals: vec![],
        },
    );
    // Alice's device was never confirmed here: the fingerprint is asked about first.
    let asked = bob
        .until("SenderCheck", |e| match e {
            Evt::SenderCheck { id, pending, .. } if *id == tid => {
                Some(Some((pending.entry.device_id, pending.entry.fingerprint.clone())))
            }
            Evt::Received { .. } => Some(None),
            _ => None,
        })
        .await?;
    rep.check(
        "bob: ilk dosyada gönderenin parmak izi sorulur, dosya inmez",
        "SenderCheck",
        format!("{asked:?}"),
        asked.is_some() && std::fs::read_dir(&target).is_ok_and(|mut d| d.next().is_none()),
    );
    bob.send(
        "Receive",
        Cmd::Receive {
            id: tid,
            dir: target.clone(),
            approvals: asked.into_iter().collect(),
        },
    );
    let (out, status) = bob
        .until("Received", |e| {
            if let Evt::Received { id, path, status, .. } = e {
                (*id == tid).then(|| (path.clone(), *status))
            } else {
                None
            }
        })
        .await?;
    rep.check(
        "bob: kabul → hedef klasöre kaydedildi",
        target.display().to_string(),
        format!("{} [{status}]", out.display()),
        {
            let canon = |p: &std::path::Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
            canon(&out).starts_with(canon(&target))
        },
    );
    rep.file_proof("D01 masaüstü dosya", &src, &out)?;

    // Sender label flips only once the edge reports DELIVERED (receipt) — polled via Refresh.
    let deadline = Instant::now() + WAIT;
    let mut last = None;
    while Instant::now() < deadline {
        alice.send("Refresh", Cmd::Refresh);
        last = alice
            .until("giden kutusu", |e| {
                if let Evt::Lists { outbox, .. } = e {
                    Some(outbox.iter().find(|t| t.transfer_id == tid).map(|t| t.state))
                } else {
                    None
                }
            })
            .await?;
        if last == Some(TransferState::Delivered) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let st = last.ok_or("giden kutusunda aktarım yok")?;
    let receipt = crate::util::sql(
        &edge.db(),
        &format!("SELECT count(*) FROM receipts WHERE transfer_id='{tid}'"),
    )
    .unwrap_or_else(|e| format!("? ({e})"));
    rep.check(
        "alice: makbuz sonrası logic::state_label",
        "Teslim edildi (DELIVERED, makbuz kaydı var)",
        format!(
            "{st:?} → {} ; makbuz satırı={}",
            logic::state_label(st).0,
            receipt.trim()
        ),
        st == TransferState::Delivered && logic::state_label(st).0 == "Teslim edildi",
    );

    // ---- personal messages
    alice.send("NewDirect", Cmd::NewDirect(b.user_id));
    let conv = alice
        .until("ChatCreated", |e| {
            if let Evt::ChatCreated(v) = e {
                Some(v.conversation_id)
            } else {
                None
            }
        })
        .await?;
    post(rep, alice, conv, "Merhaba Bob — masaüstünden").await?;
    let got = open(bob, conv).await?;
    rep.check(
        "bob: kişisel mesaj alındı",
        "Merhaba Bob — masaüstünden",
        format!("{got:?}"),
        got.iter().any(|t| t == "Merhaba Bob — masaüstünden"),
    );
    post(rep, bob, conv, "Aldım Alice 👍").await?;
    let got = open(alice, conv).await?;
    rep.check(
        "alice: yanıt alındı",
        "Aldım Alice 👍",
        format!("{got:?}"),
        got.iter().any(|t| t == "Aldım Alice 👍"),
    );

    // ---- group message
    alice.send(
        "NewGroup",
        Cmd::NewGroup {
            title: "D01 Proje".into(),
            members: vec![b.user_id],
        },
    );
    let group = alice
        .until("grup", |e| {
            if let Evt::ChatCreated(v) = e {
                Some(v.conversation_id)
            } else {
                None
            }
        })
        .await?;
    post(rep, alice, group, "Grup: toplantı 14:00").await?;
    let got = open(bob, group).await?;
    rep.check(
        "bob: grup mesajı alındı",
        "Grup: toplantı 14:00",
        format!("{got:?}"),
        got.iter().any(|t| t == "Grup: toplantı 14:00"),
    );

    // ---- logout
    for d in [alice, bob] {
        d.send("Logout", Cmd::Logout);
        d.until("LoggedOut", |e| matches!(e, Evt::LoggedOut).then_some(()))
            .await?;
        let st = d
            .until("adım", |e| {
                if let Evt::Step { step, .. } = e {
                    Some(*step)
                } else {
                    None
                }
            })
            .await?;
        rep.eq(&format!("{}: çıkış → giriş ekranı", d.name), Step::Login, st);
    }
    rep.notes.push("Kapsam: guide-desktop worker katmanı (egui ekranlarının gönderdiği Cmd/aldığı Evt) gerçek edge'e karşı. Pencere çizimi (egui) bu durumda otomatik DOĞRULANMADI; ekranlar guide-desktop birim testlerinde egui_kittest ile sürülür. Ekran etiketleri logic:: birim testleriyle ve burada logic::state_label/validate_* çağrılarıyla denetlendi.".into());
    Ok(())
}

/// Post as in the chat screen: first attempt → fingerprint prompt (TrustNeeded) → re-send with the
/// compared fingerprints (what "Karşılaştırdım, gönder" does).
async fn post(rep: &mut CaseReport, d: &mut Desk, conv: Uuid, text: &str) -> R<()> {
    let msg = Outgoing {
        conv,
        text: text.into(),
        reply_to: None,
        file: None,
        approvals: vec![],
    };
    d.send("Post", Cmd::Post(msg));
    let r = d
        .until("Posted/TrustNeeded", |e| match e {
            Evt::Posted { conv: c, .. } if *c == conv => Some(None),
            Evt::TrustNeeded { msg, pending } => Some(Some((
                msg.clone(),
                pending
                    .iter()
                    .map(|p| (p.entry.device_id, p.entry.fingerprint.clone()))
                    .collect::<Vec<_>>(),
            ))),
            _ => None,
        })
        .await?;
    if let Some((mut msg, approvals)) = r {
        rep.steps.push(format!(
            "{}: parmak izi onayı istendi ({} cihaz), karşılaştırıldı ve yeniden gönderildi",
            d.name,
            approvals.len()
        ));
        msg.approvals = approvals;
        d.send("Post(onaylı)", Cmd::Post(msg));
        d.until("Posted", |e| {
            matches!(e, Evt::Posted { conv: c, .. } if *c == conv).then_some(())
        })
        .await?;
    }
    Ok(())
}

async fn open(d: &mut Desk, conv: Uuid) -> R<Vec<String>> {
    d.send("Chats", Cmd::Chats);
    d.until("Chats", |e| matches!(e, Evt::Chats(_)).then_some(())).await?;
    d.send("OpenChat", Cmd::OpenChat(conv));
    d.until("Chat", |e| {
        if let Evt::Chat { view, messages } = e {
            (view.conversation_id == conv).then(|| messages.iter().map(|m| m.text.clone()).collect())
        } else {
            None
        }
    })
    .await
}
