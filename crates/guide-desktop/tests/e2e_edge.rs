//! The desktop worker against a real edge process: what only shows with a server on the other side
//! (certificate life, a new enrollment, the question about a sender, signing out).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use guide_client::localstore::SenderTrust;
use guide_client::{KeyStore, Profile, TrustDecision};
use guide_desktop::worker::{Cmd, Evt, Outgoing, Step, Worker};
use guide_system::{admin::Admin, edge::Edge, member};
use uuid::Uuid;
use zeroize::Zeroizing;

const WAIT: Duration = Duration::from_secs(60);
const DAY: i64 = 24 * 3600;

struct Desk {
    name: &'static str,
    password: String,
    user_id: String,
    profile: Profile,
    store: Arc<dyn KeyStore>,
    w: Worker,
    rx: Receiver<Evt>,
}

impl Desk {
    fn spawn(clients: &Path, name: &'static str) -> Self {
        let profile = Profile::open_in(clients, name).unwrap();
        let store = member::store_for(clients, name).unwrap();
        let (tx, rx) = channel();
        let w = Worker::spawn_with_store(profile.clone(), store.clone(), tx, Arc::new(|| {}));
        Self {
            name,
            password: guide_system::util::random_secret(),
            user_id: String::new(),
            profile,
            store,
            w,
            rx,
        }
    }

    /// The first event `f` accepts; an error it does not accept fails the test.
    fn until<T>(&self, what: &str, mut f: impl FnMut(&Evt) -> Option<T>) -> T {
        let end = Instant::now() + WAIT;
        loop {
            let e = self
                .rx
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|e| panic!("{}: {what}: {e}", self.name));
            if let Some(v) = f(&e) {
                return v;
            }
            if let Evt::Error(err) | Evt::PostFailed { err, .. } | Evt::ReceiveFailed { err, .. } = &e {
                panic!("{}: {what}: {} {}", self.name, err.code, err.detail);
            }
        }
    }

    fn step(&self) -> (Step, bool, bool) {
        self.until("adım", |e| match e {
            Evt::Step {
                step,
                cert_expired,
                has_messages,
                ..
            } => Some((*step, *cert_expired, *has_messages)),
            _ => None,
        })
    }

    fn error(&self) -> String {
        self.until("hata", |e| match e {
            Evt::Error(e) => Some(e.code.clone()),
            _ => None,
        })
    }

    fn login(&self) {
        self.w.send(Cmd::Login {
            user: self.name.into(),
            pass: Zeroizing::new(self.password.clone()),
        });
        self.until("giriş", |e| matches!(e, Evt::LoggedIn(..)).then_some(()));
    }

    fn logout(&self) {
        self.w.send(Cmd::Logout);
        self.until("çıkış", |e| matches!(e, Evt::LoggedOut).then_some(()));
        assert_eq!(self.step().0, Step::Login);
    }

    /// The administrator compares the fingerprint and approves; the certificate is installed.
    async fn approved(&self, admin: &Admin) {
        let shown = self.until("kayıt", |e| match e {
            Evt::Enrolled { fingerprint } => fingerprint.clone(),
            _ => None,
        });
        assert_eq!(self.step().0, Step::Awaiting);
        let device = self.profile.load_config().unwrap().device_id.unwrap().to_string();
        assert_eq!(admin.device_fingerprint(&device).await.unwrap(), shown);
        admin.approve(&device).await.unwrap();
        self.w.send(Cmd::Poll);
        self.until("onay", |e| matches!(e, Evt::Approved { .. }).then_some(()));
        assert_eq!(self.step().0, Step::Login);
    }

    async fn set_up(&mut self, edge: &Edge, admin: &Admin) {
        assert_eq!(self.step().0, Step::Institution);
        self.w.send(Cmd::Init {
            edge: edge.url(),
            ca: edge.ca_cert(),
        });
        assert_eq!(self.step().0, Step::Enroll);
        self.user_id = admin.create_user(self.name, &self.password).await.unwrap();
        self.w.send(Cmd::EnrollCsr {
            code: admin.enrollment_code(&self.user_id).await.unwrap(),
            user: self.name.into(),
            pass: Zeroizing::new(self.password.clone()),
            device: "masaustu".into(),
        });
        self.approved(admin).await;
        self.login();
    }

    fn reenroll(&self, code: String, user: &str) {
        self.w.send(Cmd::Reenroll {
            code,
            user: user.into(),
            pass: Zeroizing::new(self.password.clone()),
            device: "yeni".into(),
        });
    }

    /// Send and confirm the devices that are asked about.
    fn post(&self, conv: Uuid, text: &str) {
        let mut msg = Outgoing {
            conv,
            text: text.into(),
            reply_to: None,
            file: None,
            approvals: vec![],
        };
        self.w.send(Cmd::Post(msg.clone()));
        let asked = self.until("gönderim", |e| match e {
            Evt::Posted { .. } => Some(vec![]),
            Evt::TrustNeeded { pending, .. } => Some(pending.iter().map(|p| p.entry.clone()).collect()),
            _ => None,
        });
        if !asked.is_empty() {
            msg.approvals = asked.into_iter().map(|e| (e.device_id, e.fingerprint)).collect();
            self.w.send(Cmd::Post(msg));
            self.until("onaylı gönderim", |e| matches!(e, Evt::Posted { .. }).then_some(()));
        }
    }

    /// Texts and unread count of a chat, read from this device only.
    fn local(&self, conv: Uuid) -> Vec<String> {
        self.w.send(Cmd::ShowLocal(conv));
        self.until("yerel sohbet", |e| match e {
            Evt::ChatLocal { conv: c, messages } if *c == conv => {
                Some(messages.iter().map(|m| m.text.clone()).collect())
            }
            _ => None,
        })
    }

    fn unread(&self, conv: Uuid) -> u64 {
        self.w.send(Cmd::Chats);
        self.until("sohbetler", |e| match e {
            Evt::Chats(l) => l.iter().find(|c| c.view.conversation_id == conv).map(|c| c.unread),
            _ => None,
        })
    }
}

fn signal(edge: &Edge, name: &str) {
    let pid = edge.pid().unwrap().to_string();
    let ok = std::process::Command::new("kill").args([name, &pid]).status().unwrap();
    assert!(ok.success());
}

/// The first file of a sender asks once; the answer is remembered.
async fn a_new_sender_is_asked_about_once(alice: &Desk, bob: &Desk, root: &Path) {
    alice.w.send(Cmd::Directory);
    let to = alice.until("dizin", |e| match e {
        Evt::Directory(v) => v.iter().find(|p| p.entry.user_id.to_string() == bob.user_id).cloned(),
        _ => None,
    });
    let target = root.join("gelen");
    std::fs::create_dir_all(&target).unwrap();
    let files = || std::fs::read_dir(&target).unwrap().count();
    let mut asked = vec![];
    for name in ["bir.txt", "iki.txt"] {
        let src: PathBuf = root.join(name);
        std::fs::write(&src, name).unwrap();
        alice.w.send(Cmd::Send {
            entry: to.entry.clone(),
            decision: TrustDecision {
                accept_new: true,
                accept_changed: false,
            },
            path: src,
        });
        let id = alice.until("dosya", |e| match e {
            Evt::SendDone { result, .. } => Some(result.as_ref().unwrap().transfer_id),
            _ => None,
        });
        bob.w.send(Cmd::Refresh);
        let sender = bob.until("gelen kutusu", |e| match e {
            Evt::Lists { senders, .. } => senders.get(&id).copied(),
            _ => None,
        });
        let receive = |approvals: Vec<(Uuid, String)>| {
            bob.w.send(Cmd::Receive {
                id,
                dir: target.clone(),
                approvals,
            });
            bob.until("alım", |e| match e {
                Evt::SenderCheck { id: i, pending, .. } if *i == id => {
                    Some(Some((pending.entry.device_id, pending.entry.fingerprint.clone())))
                }
                Evt::Received { id: i, .. } if *i == id => Some(None),
                _ => None,
            })
        };
        let before = files();
        let question = receive(vec![]);
        asked.push((sender, question.is_some()));
        if let Some((device, fp)) = question {
            assert_eq!(files(), before, "nothing is downloaded before the answer");
            // Another key than the one that was compared is asked about again.
            assert!(receive(vec![(device, "baska".into())]).is_some());
            assert!(receive(vec![(device, fp)]).is_none());
        }
        assert_eq!(files(), before + 1);
    }
    assert_eq!(asked, [(SenderTrust::New, true), (SenderTrust::Known, false)]);
}

async fn messages(alice: &Desk, bob: &Desk) -> Uuid {
    alice.w.send(Cmd::NewDirect(bob.user_id.parse().unwrap()));
    let conv = alice.until("sohbet", |e| match e {
        Evt::ChatCreated(v) => Some(v.conversation_id),
        _ => None,
    });
    alice.post(conv, "eski cihaz");
    let end = Instant::now() + WAIT;
    while bob.unread(conv) != 1 {
        assert!(Instant::now() < end, "ileti gelmedi");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Opening a chat is not reading it: only the window knows whether anyone looks.
    bob.w.send(Cmd::OpenChat(conv));
    bob.until("sohbet", |e| matches!(e, Evt::Chat { .. }).then_some(()));
    assert_eq!(bob.unread(conv), 1);
    bob.w.send(Cmd::MarkRead(conv));
    while bob.unread(conv) != 0 {
        assert!(Instant::now() < end, "okunmadı");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    conv
}

/// A device certificate lives 90 days and is due after 60. The issuing CA of the lab outlives it:
/// an edge refuses a renewal that would end no later.
async fn the_certificate_is_renewed_without_a_break(alice: &Desk) {
    let cert = alice.profile.cert_path();
    let first = std::fs::read(&cert).unwrap();
    alice.logout();
    alice.w.send(Cmd::ClockOffset(61 * DAY));
    assert_eq!(alice.step(), (Step::Login, false, true));
    alice.login();
    assert_ne!(std::fs::read(&cert).unwrap(), first, "yeni sertifika");
    alice.w.send(Cmd::Directory);
    alice.until("dizin", |e| matches!(e, Evt::Directory(_)).then_some(()));
    alice.logout();
}

async fn an_expired_device_enrolls_again(edge: &mut Edge, admin: &Admin, alice: &Desk, conv: Uuid) {
    alice.w.send(Cmd::ClockOffset(100 * DAY));
    assert_eq!(alice.step(), (Step::Login, true, true));
    alice.w.send(Cmd::ClockOffset(0));
    assert_eq!(alice.step(), (Step::Login, false, true));

    // Nothing is given up for an edge that is not there, and nobody else gets this history.
    let keys = || alice.store.get("device-keys").unwrap();
    let (before, old) = (keys(), alice.profile.load_config().unwrap().device_id);
    edge.stop().unwrap();
    alice.reenroll("kod".into(), "alice");
    alice.error();
    edge.start().await.unwrap();
    alice.reenroll("kod".into(), "mehmet");
    assert_eq!(alice.error(), "OTHER_USER");
    assert!(keys() == before && alice.profile.cert_path().exists());

    // The old keys are gone after a wrong code. The history still belongs to the same user.
    alice.reenroll("kod".into(), "alice");
    alice.error();
    assert_eq!(alice.step(), (Step::Enroll, false, true));
    alice.w.send(Cmd::EnrollCsr {
        code: "kod".into(),
        user: "mehmet".into(),
        pass: Zeroizing::new("parola".into()),
        device: "yeni".into(),
    });
    assert_eq!(alice.error(), "OTHER_USER");

    let code = admin.enrollment_code(&alice.user_id).await.unwrap();
    alice.reenroll(code, "alice");
    alice.approved(admin).await;
    alice.login();
    assert_ne!(alice.profile.load_config().unwrap().device_id, old);
    assert_eq!(alice.local(conv), ["eski cihaz"]);
}

/// An edge that takes the connection and says nothing must not keep anyone signed in.
async fn signing_out_does_not_wait_for_the_edge(edge: &Edge, alice: &Desk, bob: &Desk, conv: Uuid) {
    signal(edge, "-STOP");
    let begun = Instant::now();
    alice.w.send(Cmd::Logout);
    alice.until("çıkış", |e| matches!(e, Evt::LoggedOut).then_some(()));
    assert!(begun.elapsed() < Duration::from_secs(1), "{:?}", begun.elapsed());
    assert_eq!(alice.step(), (Step::Login, false, true));
    assert!(alice.store.get("refresh-token").unwrap().is_none());
    alice.until("uyarı", |e| matches!(e, Evt::LogoutUnconfirmed).then_some(()));
    assert!(begun.elapsed() < Duration::from_secs(10), "{:?}", begun.elapsed());
    assert!(alice.store.get("refresh-token").unwrap().is_none());
    signal(edge, "-CONT");

    // A message without a session is answered, not swallowed.
    alice.w.send(Cmd::Post(Outgoing {
        conv,
        text: "oturumsuz".into(),
        reply_to: None,
        file: None,
        approvals: vec![],
    }));
    let failed = alice.until("başarısız gönderim", |e| match e {
        Evt::PostFailed { conv, .. } => Some(*conv),
        _ => None,
    });
    assert_eq!(failed, conv);

    alice.w.send(Cmd::Wipe { forget_devices: false });
    alice.until("silme", |e| matches!(e, Evt::Wiped).then_some(()));
    assert_eq!(alice.step(), (Step::Login, false, false));
    assert!(alice.profile.trust_path().exists());

    bob.w.send(Cmd::LogoutAndWipe { forget_devices: true });
    bob.until("çıkış", |e| matches!(e, Evt::LoggedOut).then_some(()));
    bob.until("silme", |e| matches!(e, Evt::Wiped).then_some(()));
    assert_eq!(bob.step(), (Step::Login, false, false));
    assert!(!bob.profile.trust_path().exists());
    bob.login();
}

async fn scenario(root: &Path) {
    let mut edge = Edge::new(&root.join("edge")).unwrap();
    edge.setup().unwrap();
    edge.start().await.unwrap();
    let admin = Admin::login(&edge).await.unwrap();
    let clients = member::clients_root(root);
    let mut alice = Desk::spawn(&clients, "alice");
    let mut bob = Desk::spawn(&clients, "bob");
    alice.set_up(&edge, &admin).await;
    bob.set_up(&edge, &admin).await;
    a_new_sender_is_asked_about_once(&alice, &bob, root).await;
    let conv = messages(&alice, &bob).await;
    the_certificate_is_renewed_without_a_break(&alice).await;
    an_expired_device_enrolls_again(&mut edge, &admin, &alice, conv).await;
    signing_out_does_not_wait_for_the_edge(&edge, &alice, &bob, conv).await;
    edge.stop().unwrap();
}

/// On an own small APFS image, as in guide-mobile-core: the edge's free-space check must not depend
/// on how full the developer's disk is.
#[test]
fn the_desktop_worker_against_a_real_edge() {
    let disk = guide_system::disk::DiskImage::create(&format!("desktop-e2e-{}", std::process::id())).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(scenario(&disk.path().join("run")));
    drop(disk);
}
