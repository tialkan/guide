//! Mobile core against a real `guide-edge` process (tests/system helpers): CSR enrollment with
//! admin approval, login, file send/receive with fingerprint confirmation, direct messages.
//! Secrets live in an in-memory fake of the platform `SecretStore` (Keychain/Keystore stand-in).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use guide_mobile_core::*;
use guide_system::admin::Admin;
use guide_system::edge::Edge;

/// The second field names an item whose value can no longer be read.
#[derive(Default)]
struct FakeStore(Mutex<HashMap<String, Vec<u8>>>, Mutex<Option<&'static str>>);

impl SecretStore for FakeStore {
    fn get(&self, item: String) -> Result<Option<Vec<u8>>, SecretStoreError> {
        if *self.1.lock().unwrap() == Some(item.as_str()) {
            return Err(SecretStoreError::Failed {
                message: "anahtar kayıp".into(),
            });
        }
        Ok(self.0.lock().unwrap().get(&item).cloned())
    }
    fn set(&self, item: String, value: Vec<u8>) -> Result<(), SecretStoreError> {
        self.0.lock().unwrap().insert(item, value);
        Ok(())
    }
    fn delete(&self, item: String) -> Result<(), SecretStoreError> {
        let mut lost = self.1.lock().unwrap();
        if *lost == Some(item.as_str()) {
            *lost = None;
        }
        self.0.lock().unwrap().remove(&item);
        Ok(())
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<CoreEvent>>);

impl EventListener for Events {
    fn on_event(&self, event: CoreEvent) {
        self.0.lock().unwrap().push(event);
    }
}

struct Phone {
    core: Arc<GuideCore>,
    store: Arc<FakeStore>,
    events: Arc<Events>,
    me: Me,
    user_id: String,
    password: String,
}

/// The administrator approves the shown fingerprint and the phone picks up its certificate.
async fn approve(admin: &Admin, core: &GuideCore, info: &EnrollInfo) {
    let listed = admin.device_fingerprint(&info.device_id).await.unwrap();
    assert_eq!(info.device_fingerprint.replace(' ', ""), listed);
    admin.approve(&info.device_id).await.unwrap();
    until("kayıt onayı", async || match core.poll_enrollment().await.unwrap() {
        EnrollmentPoll::Approved => Some(()),
        EnrollmentPoll::Pending => None,
        other => panic!("yoklama {other:?}"),
    })
    .await;
    assert_eq!(core.status().await.unwrap().step, SetupStep::Login);
}

fn code_of<T: std::fmt::Debug>(r: Result<T, CoreError>) -> String {
    match r {
        Err(CoreError::Failed { code, .. }) => code,
        other => panic!("hata kodu beklenirdi: {other:?}"),
    }
}

async fn phone(edge: &Edge, admin: &Admin, root: &Path, name: &str) -> Phone {
    let password = guide_system::util::random_secret();
    let user_id = admin.create_user(name, &password).await.unwrap();
    let store = Arc::new(FakeStore::default());
    let events = Arc::new(Events::default());
    let core = GuideCore::new(
        root.join("phones").display().to_string(),
        name.into(),
        store.clone(),
        events.clone(),
    )
    .unwrap();
    assert_eq!(core.status().await.unwrap().step, SetupStep::Institution);

    let ca = std::fs::read_to_string(edge.ca_cert()).unwrap();
    assert!(
        core.configure(edge.url(), "not a pem".into()).await.is_err(),
        "a CA that is not PEM is refused"
    );
    let st = core.configure(edge.url(), ca).await.unwrap();
    assert_eq!(st.step, SetupStep::Enroll);
    assert!(!st.p2p_enabled);

    let csr = core.make_csr().await.unwrap();
    assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
    let code = admin.enrollment_code(&user_id).await.unwrap();
    let info = core
        .enroll(code, name.into(), password.clone(), format!("{name}-telefon"))
        .await
        .unwrap();
    assert_eq!(core.status().await.unwrap().step, SetupStep::Awaiting);
    assert_eq!(core.poll_enrollment().await.unwrap(), EnrollmentPoll::Pending);
    assert!(
        core.login(name.into(), password.clone()).await.is_err(),
        "login refused while the enrollment is pending"
    );
    approve(admin, &core, &info).await;
    let st = core.status().await.unwrap();
    assert!(st.cert_expires_at.is_some() && st.cert_state == Some(CertState::Valid));
    let me = core.login(name.into(), password.clone()).await.unwrap();
    assert_eq!(me.device_id.as_deref(), Some(info.device_id.as_str()));
    assert!(core.status().await.unwrap().logged_in);
    Phone {
        core,
        store,
        events,
        me,
        user_id,
        password,
    }
}

/// No secret from the platform store may appear in any file of the profile.
fn assert_no_secret_on_disk(p: &Phone, dir: &Path) {
    let secrets: Vec<Vec<u8>> = p
        .store
        .0
        .lock()
        .unwrap()
        .values()
        .filter(|v| v.len() >= 16)
        .cloned()
        .collect();
    assert!(
        secrets.len() >= 3,
        "device keys, TLS key and refresh token are in the store"
    );
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let data = std::fs::read(&path).unwrap();
            for s in &secrets {
                assert!(
                    !data.windows(s.len()).any(|w| w == s.as_slice()),
                    "{} bir sırrı düz metin içeriyor",
                    path.display()
                );
            }
        }
    }
}

async fn until<T>(what: &str, mut f: impl AsyncFnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(Instant::now() < deadline, "zaman aşımı: {what}");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

async fn scenario(root: &Path) {
    let mut edge = Edge::new(root).unwrap();
    edge.setup().unwrap();
    edge.start().await.unwrap();
    let admin = Admin::login(&edge).await.unwrap();

    let alice = phone(&edge, &admin, root, "alice").await;
    let bob = phone(&edge, &admin, root, "bob").await;
    let phones = root.join("phones/profiles");
    assert_no_secret_on_disk(&alice, &phones.join("alice"));
    assert_no_secret_on_disk(&bob, &phones.join("bob"));

    // ---- file: bob → alice, with fingerprint confirmation
    let contacts = bob.core.directory(Some("alice".into())).await.unwrap();
    let to = contacts
        .iter()
        .find(|c| Some(&c.device_id) == alice.me.device_id.as_ref())
        .expect("alice in the directory")
        .clone();
    assert_eq!(to.trust, Trust::New);
    let src = root.join("rapor.bin");
    let body: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &body).unwrap();
    let path = src.display().to_string();
    match bob.core.send_file(to.device_id.clone(), path.clone(), None).await {
        Err(CoreError::TrustRequired { pending }) => {
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].contact.fingerprint, to.fingerprint);
        }
        other => panic!("first send must ask for the fingerprint: {other:?}"),
    }
    assert!(
        bob.core
            .send_file(to.device_id.clone(), path.clone(), Some("yanlis-iz".into()))
            .await
            .is_err(),
        "a different fingerprint is not an approval"
    );
    let sent = bob
        .core
        .send_file(to.device_id.clone(), path, Some(to.fingerprint.clone()))
        .await
        .unwrap();
    assert_eq!(sent.file_name.as_deref(), Some("rapor.bin"));
    assert!(bob.events.0.lock().unwrap().iter().any(|e| matches!(
        e,
        CoreEvent::TransferProgress { phase: Phase::Uploading, transfer_id, .. } if *transfer_id == sent.transfer_id
    )));

    let id = sent.transfer_id.clone();
    until("alice gelen kutusu", async || {
        let l = alice.core.transfers().await.unwrap();
        l.inbox
            .iter()
            .any(|t| t.transfer_id == id && t.state == "QUEUED")
            .then_some(())
    })
    .await;
    // Alice has never confirmed bob's device, and is told so before the download.
    let inbox = alice.core.transfers().await.unwrap().inbox;
    let waiting = inbox.iter().find(|t| t.transfer_id == id).unwrap();
    assert_eq!((waiting.sender_trust, waiting.receipt), (Some(Trust::New), None));
    let sender = alice
        .core
        .incoming_trust(id.clone())
        .await
        .unwrap()
        .expect("bob is new");
    assert_eq!(sender.reason, TrustReason::FirstMeeting);
    assert_eq!((sender.known_devices_of_user, sender.new_member), (0, false));
    assert_eq!(Some(&sender.contact.device_id), bob.me.device_id.as_ref());
    let dest = root.join("alice-indirilen");
    std::fs::create_dir_all(&dest).unwrap();
    let got = alice
        .core
        .accept_transfer(sent.transfer_id.clone(), dest.display().to_string(), vec![])
        .await
        .unwrap();
    assert_eq!(std::fs::read(&got.path).unwrap(), body);
    assert!(got.receipt_sent);
    assert_eq!(got.sender_trust, Some(Trust::New));
    let delivered = until("bob teslim", async || {
        let l = bob.core.transfers().await.unwrap();
        l.outbox
            .into_iter()
            .find(|t| t.transfer_id == id && t.state == "DELIVERED")
    })
    .await;
    assert_eq!(delivered.receipt, Some(ReceiptState::Verified));
    assert!(!delivered.resumable && delivered.sender_trust.is_none());

    // A second transfer is rejected by the recipient.
    let src2 = root.join("ikinci.txt");
    std::fs::write(&src2, b"istenmeyen").unwrap();
    let second = bob
        .core
        .send_file(to.device_id.clone(), src2.display().to_string(), None)
        .await
        .expect("fingerprint already confirmed");
    let id2 = second.transfer_id.clone();
    until("ikinci aktarım", async || {
        let l = alice.core.transfers().await.unwrap();
        l.inbox
            .iter()
            .any(|t| t.transfer_id == id2 && t.state == "QUEUED")
            .then_some(())
    })
    .await;
    // Confirmed from the contact card: a wrong fingerprint changes nothing, the right one holds.
    let approval = |fingerprint: &str| Approval {
        device_id: sender.contact.device_id.clone(),
        fingerprint: fingerprint.into(),
    };
    assert!(alice.core.confirm_devices(vec![approval("yanlis-iz")]).await.is_err());
    assert!(alice.core.incoming_trust(id2.clone()).await.unwrap().is_some());
    alice
        .core
        .confirm_devices(vec![approval(&sender.contact.fingerprint)])
        .await
        .unwrap();
    assert!(alice.core.incoming_trust(id2.clone()).await.unwrap().is_none());
    let inbox = alice.core.transfers().await.unwrap().inbox;
    let second = inbox.iter().find(|t| t.transfer_id == id2).unwrap();
    assert_eq!(second.sender_trust, Some(Trust::Known));
    assert_eq!(alice.core.reject_transfer(id2).await.unwrap().state, "REJECTED");

    // Erasing the store and the confirmations leaves the session alone.
    alice.core.wipe_local_messages(true).await.unwrap();
    assert!(alice.core.status().await.unwrap().logged_in);
    let inbox = alice.core.transfers().await.unwrap().inbox;
    assert!(
        inbox
            .iter()
            .all(|t| t.sender_trust == Some(Trust::New) && t.file_name.is_none())
    );

    // ---- messages: bob ↔ alice
    let chat = bob.core.create_direct_chat(alice.me.user_id.clone()).await.unwrap();
    assert!(!chat.group);
    let m = bob
        .core
        .send_message(chat.conversation_id.clone(), "merhaba alice".into(), None, vec![])
        .await
        .unwrap();
    assert!(m.outgoing);
    let conv = chat.conversation_id.clone();
    let chats = until("alice sohbeti", async || {
        let c = alice.core.chats().await.unwrap();
        c.chats
            .iter()
            .any(|c| c.conversation_id == conv && c.unread > 0)
            .then_some(c)
    })
    .await;
    assert!(!chats.stale && chats.problem.is_none() && chats.failed_messages == 0);
    assert!(
        chats
            .chats
            .iter()
            .any(|c| c.last_text.as_deref() == Some("merhaba alice"))
    );
    let opened = alice.core.open_chat(conv.clone()).await.unwrap();
    assert!(!opened.stale && opened.problem.is_none());
    let msgs = opened.messages;
    let last = msgs.last().unwrap();
    assert_eq!((&last.display_time, &last.clock_note), (&last.received_at, &None));
    assert_eq!(msgs.last().map(|m| m.text.as_str()), Some("merhaba alice"));
    assert!(!msgs.last().unwrap().outgoing);

    // Without the confirmation of bob's device the reply asks first.
    assert_eq!(alice.core.chat_trust(conv.clone()).await.unwrap().len(), 1);
    let pending = match alice
        .core
        .send_message(conv.clone(), "selam bob".into(), Some(m.message_id.clone()), vec![])
        .await
    {
        Err(CoreError::TrustRequired { pending }) => pending,
        other => panic!("reply must ask for bob's fingerprint: {other:?}"),
    };
    let approvals = pending
        .iter()
        .map(|p| Approval {
            device_id: p.contact.device_id.clone(),
            fingerprint: p.contact.fingerprint.clone(),
        })
        .collect();
    alice
        .core
        .send_message(conv.clone(), "selam bob".into(), Some(m.message_id.clone()), approvals)
        .await
        .unwrap();
    assert!(alice.core.chat_trust(conv.clone()).await.unwrap().is_empty());
    let back = until("bob yanıt", async || {
        let v = bob.core.open_chat(conv.clone()).await.unwrap().messages;
        v.iter().find(|m| m.text == "selam bob").cloned()
    })
    .await;
    assert_eq!(back.reply_to.as_deref(), Some(m.message_id.as_str()));

    // ---- read receipts: alice reads bob's message; bob's bubble goes to two blue ticks.
    assert_eq!(
        alice.core.read_receipts().await.unwrap(),
        ReadReceipts {
            enabled: true,
            organization_enabled: true
        }
    );
    assert!(
        alice.core.mark_chat_read(conv.clone()).await.unwrap(),
        "first report goes out"
    );
    assert!(
        !alice.core.mark_chat_read(conv.clone()).await.unwrap(),
        "nothing new: not sent again"
    );
    let read = until("bob okundu", async || {
        let v = bob.core.open_chat(conv.clone()).await.unwrap().messages;
        v.into_iter()
            .find(|x| x.message_id == m.message_id && x.status == MessageStatus::Read)
    })
    .await;
    assert!(read.read_by_all && read.read_count == 1 && read.recipient_users == 1);
    assert!(bob.core.mark_chat_read(conv.clone()).await.unwrap());
    until("alice okundu", async || {
        let v = alice.core.open_chat(conv.clone()).await.unwrap().messages;
        v.into_iter().find(|x| x.text == "selam bob" && x.read_by_all)
    })
    .await;
    // Alice turns it off: she no longer sees bob's read state either.
    let off = alice.core.set_read_receipts(false).await.unwrap();
    assert!(!off.enabled && off.organization_enabled);
    let hidden = alice.core.open_chat(conv.clone()).await.unwrap().messages;
    let mine = hidden.iter().find(|x| x.text == "selam bob").unwrap();
    assert_eq!((mine.read_count, mine.status), (0, MessageStatus::Delivered));
    alice.core.set_read_receipts(true).await.unwrap();

    // ---- group: bob creates it, shares a file in it, alice reads and leaves.
    let group = bob
        .core
        .create_group_chat("Proje".into(), vec![alice.me.user_id.clone()])
        .await
        .unwrap();
    assert!(group.group && group.members.len() == 2);
    let note = root.join("not.txt");
    std::fs::write(&note, b"grup dosyasi").unwrap();
    let shared = bob
        .core
        .share_file(
            group.conversation_id.clone(),
            note.display().to_string(),
            "ek".into(),
            vec![],
        )
        .await
        .unwrap();
    assert!(shared.missed_note.is_none());
    let shared = shared.message;
    assert_eq!(shared.transfer_ids.len(), 1, "one transfer for alice's single device");
    let gid = group.conversation_id.clone();
    let seen = until("grup mesajı", async || {
        let _ = alice.core.chats().await.unwrap();
        let v = alice.core.open_chat(gid.clone()).await.unwrap().messages;
        v.into_iter().find(|m| m.text == "ek")
    })
    .await;
    assert_eq!(seen.transfer_ids, shared.transfer_ids);
    alice.core.leave_chat(gid.clone()).await.unwrap();
    let listed = |l: ChatList| l.chats.iter().any(|c| c.conversation_id == gid);
    assert!(listed(alice.core.local_chats().await.unwrap()));
    assert!(!listed(alice.core.chats().await.unwrap()));
    assert!(
        !listed(alice.core.local_chats().await.unwrap()),
        "a chat that was left does not come back without a network"
    );

    // An upload the sender cancels before the recipient accepts.
    let src3 = root.join("vazgecildi.txt");
    std::fs::write(&src3, b"iptal").unwrap();
    let third = bob
        .core
        .send_file(to.device_id.clone(), src3.display().to_string(), None)
        .await
        .unwrap();
    assert_eq!(
        bob.core.cancel_transfer(third.transfer_id).await.unwrap().state,
        "CANCELLED"
    );

    // ---- restart: the stored session continues without a password; logout ends it.
    // The app container moves (iOS update/restore): the profile still opens from the new place.
    drop(bob.core);
    let events = Arc::new(Events::default());
    let moved = root.join("phones-moved");
    std::fs::create_dir_all(moved.join("profiles")).unwrap();
    std::fs::rename(phones.join("bob"), moved.join("profiles/bob")).unwrap();
    let profiles = moved.display().to_string();
    let again = GuideCore::new(profiles.clone(), "bob".into(), bob.store.clone(), events.clone()).unwrap();
    assert_eq!(
        again.restore_session().await.unwrap().map(|m| m.user_id),
        Some(bob.me.user_id.clone())
    );

    // ---- the app is at the sign-in form while the core still holds a live session (realtime
    // ended with an error): a password login replaces it, wrong credentials leave it signed out.
    assert!(again.status().await.unwrap().logged_in);
    assert!(
        again.login("bob".into(), "yanlis-parola".into()).await.is_err(),
        "wrong password"
    );
    let st = again.status().await.unwrap();
    assert_eq!((st.logged_in, st.step), (false, SetupStep::Login));
    assert!(matches!(again.directory(None).await, Err(CoreError::NotLoggedIn)));
    again.login("bob".into(), bob.password.clone()).await.unwrap();
    let me = again.login("bob".into(), bob.password.clone()).await.unwrap();
    assert_eq!(me.user_id, bob.me.user_id, "login over a live session");
    events.0.lock().unwrap().clear();
    alice
        .core
        .send_message(conv.clone(), "yeni oturum".into(), None, vec![])
        .await
        .unwrap();
    until("yeni oturumda canlı mesaj", async || {
        events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, CoreEvent::MessagesSynced { new_messages, .. } if !new_messages.is_empty()))
            .then_some(())
    })
    .await;
    assert!(
        !events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, CoreEvent::SessionEnded { .. })),
        "the replaced session does not report an end"
    );

    again.logout().await.unwrap();
    assert!(matches!(again.directory(None).await, Err(CoreError::NotLoggedIn)));
    alice.core.logout().await.unwrap();
    assert!(
        events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, CoreEvent::SessionEnded { error: None, .. }))
    );
    edge.stop().unwrap();
}

const WAIT: Duration = Duration::from_secs(10);

/// `probe_server` tells a wrong address from a wrong certificate and changes nothing.
async fn the_probe_names_the_cause(edge: &Edge, core: &GuideCore) {
    let ca = std::fs::read_to_string(edge.ca_cert()).unwrap();
    core.probe_server(edge.url(), ca.clone()).await.unwrap();
    let closed = format!("https://127.0.0.1:{}", guide_system::util::free_port().unwrap());
    assert_eq!(code_of(core.probe_server(closed, ca).await), "SERVER_UNREACHABLE");
    let other = rcgen::generate_simple_self_signed(vec!["baska.kurum".into()]).unwrap();
    assert_eq!(
        code_of(core.probe_server(edge.url(), other.cert.pem()).await),
        "SERVER_CA_MISMATCH"
    );
    assert_eq!(core.status().await.unwrap().edge_url, Some(edge.url()));
}

fn started(events: &Events) -> Option<String> {
    events.0.lock().unwrap().iter().rev().find_map(|e| match e {
        CoreEvent::SendStarted { transfer_id, .. } => Some(transfer_id.clone()),
        _ => None,
    })
}

/// The edge goes away in the middle of an upload. The same process finishes it.
async fn an_interrupted_upload_goes_on(edge: &mut Edge, alice: &Phone, bob: &Phone, root: &Path) {
    let src = root.join("uzun.bin");
    guide_system::util::write_synthetic(&src, 7, 60_000_000).unwrap();
    let contacts = alice.core.directory(None).await.unwrap();
    let to = contacts
        .iter()
        .find(|c| Some(&c.device_id) == bob.me.device_id.as_ref())
        .unwrap();
    alice.events.0.lock().unwrap().clear();
    let send = alice.core.send_file(
        to.device_id.clone(),
        src.display().to_string(),
        Some(to.fingerprint.clone()),
    );
    let cut = async {
        until("yükleme başlasın", async || {
            let seen = alice.events.0.lock().unwrap();
            seen.iter()
                .any(|e| matches!(e, CoreEvent::TransferProgress { phase: Phase::Uploading, done, .. } if *done >= 3))
                .then_some(())
        })
        .await;
        edge.stop().unwrap();
    };
    let (sent, ()) = tokio::join!(send, cut);
    assert_eq!(code_of(sent), "UPLOAD_INTERRUPTED");
    let id = started(&alice.events).unwrap();
    edge.start().await.unwrap();
    let listed = alice.core.transfers().await.unwrap().outbox;
    let open = listed.iter().find(|t| t.transfer_id == id).unwrap();
    assert!(open.resumable || open.state == "QUEUED", "{open:?}");
    let done = alice.core.resume_transfer(id).await.unwrap();
    assert_eq!((done.state.as_str(), done.direction), ("QUEUED", Direction::Outgoing));
    assert!(!done.resumable);
    assert_eq!(done.file_name.as_deref(), Some("uzun.bin"));
}

fn has(l: &ChatMessages, text: &str) -> bool {
    l.messages.iter().any(|m| m.text == text)
}

/// Without the edge the history stays readable, until the user signs out.
async fn the_history_is_readable_without_the_edge(
    edge: &mut Edge,
    admin: &Admin,
    alice: &Phone,
    bob: Phone,
    root: &Path,
) {
    let chat = alice.core.create_direct_chat(bob.me.user_id.clone()).await.unwrap();
    let conv = chat.conversation_id;
    alice
        .core
        .send_message(conv.clone(), "kesintiden önce".into(), None, vec![])
        .await
        .unwrap();
    until("ileti", async || {
        let l = bob.core.chats().await.unwrap();
        l.chats.iter().any(|c| c.conversation_id == conv).then_some(())
    })
    .await;
    assert!(has(&bob.core.open_chat(conv.clone()).await.unwrap(), "kesintiden önce"));
    edge.stop().unwrap();

    let offline = async |core: &GuideCore, problem: Option<&str>| {
        let first = Instant::now();
        let local = core.local_messages(conv.clone()).await.unwrap();
        assert!(local.stale && has(&local, "kesintiden önce"));
        assert_eq!(core.local_chats().await.unwrap().chats.len(), 1);
        assert!(first.elapsed() < WAIT, "yerel okuma ağı beklemez");
        let l = core.chats().await.unwrap();
        assert_eq!(l.problem.as_ref().map(|p| p.code.as_str()), problem);
        assert!(l.stale);
        assert_eq!(l.chats[0].last_text.as_deref(), Some("kesintiden önce"));
        assert_eq!(l.chats[0].unread, 0);
        let m = core.open_chat(conv.clone()).await.unwrap();
        assert_eq!(m.problem.as_ref().map(|p| p.code.as_str()), problem);
        assert!(m.stale && has(&m, "kesintiden önce"));
    };
    offline(&bob.core, Some("NETWORK")).await;

    // The app is started again without a network.
    let Phone {
        core, store, events, ..
    } = bob;
    drop(core);
    let open = || {
        GuideCore::new(
            root.join("phones").display().to_string(),
            "bob".into(),
            store.clone(),
            events.clone(),
        )
        .unwrap()
    };
    let core = open();
    assert_eq!(code_of(core.restore_session().await.map(|_| ())), "NETWORK");
    offline(&core, None).await;
    assert!(core.status().await.unwrap().user_id.is_some());

    // This network is not allowed: that ends nothing.
    edge.start().await.unwrap();
    admin
        .expect(
            reqwest::Method::PATCH,
            "/admin/settings",
            Some(serde_json::json!({"expectedVersion": 1, "allowedCidrs": ["10.99.0.0/16"]})),
            200,
        )
        .await
        .unwrap();
    assert_eq!(code_of(core.restore_session().await.map(|_| ())), "address_not_allowed");
    edge.stop().unwrap();
    edge.ok(&["admin:recover-network"], None).unwrap();
    edge.start().await.unwrap();
    assert!(core.restore_session().await.unwrap().is_some());
    assert!(!core.open_chat(conv.clone()).await.unwrap().stale);

    // Signing out works without the edge and closes the history, also for the next start.
    edge.stop().unwrap();
    let begun = Instant::now();
    core.logout().await.unwrap();
    assert!(begun.elapsed() < WAIT);
    let closed = async |core: &GuideCore| {
        assert!(matches!(core.chats().await, Err(CoreError::NotLoggedIn)));
        assert!(matches!(
            core.local_messages(conv.clone()).await,
            Err(CoreError::NotLoggedIn)
        ));
        assert!(matches!(
            core.open_chat(conv.clone()).await,
            Err(CoreError::NotLoggedIn)
        ));
        assert!(core.restore_session().await.unwrap().is_none());
    };
    closed(&core).await;
    drop(core);
    closed(&open()).await;
    assert!(store.0.lock().unwrap().contains_key("local-store-key"));
    let core = open();
    core.wipe_local_messages(false).await.unwrap();
    assert!(!store.0.lock().unwrap().contains_key("local-store-key"));
    assert!(!root.join("phones/profiles/bob/local.enc").exists());
}

async fn connection_scenario(root: &Path) {
    let mut edge = Edge::new(root).unwrap();
    edge.setup().unwrap();
    edge.start().await.unwrap();
    let admin = Admin::login(&edge).await.unwrap();
    let alice = phone(&edge, &admin, root, "alice").await;
    let bob = phone(&edge, &admin, root, "bob").await;
    the_probe_names_the_cause(&edge, &alice.core).await;
    an_interrupted_upload_goes_on(&mut edge, &alice, &bob, root).await;
    the_history_is_readable_without_the_edge(&mut edge, &admin, &alice, bob, root).await;
}

/// A device certificate lives 90 days and is due after 60. The issuing CA of the lab outlives it:
/// an edge refuses a renewal that would end no later.
async fn a_login_renews_the_certificate(alice: &Phone, cert: &Path) {
    const DAY: i64 = 24 * 3600;
    let first = std::fs::read(cert).unwrap();
    alice.core.set_clock_offset(77 * DAY);
    assert_eq!(
        alice.core.status().await.unwrap().cert_state,
        Some(CertState::ExpiringSoon)
    );
    alice.core.login("alice".into(), alice.password.clone()).await.unwrap();
    assert_ne!(std::fs::read(cert).unwrap(), first, "yeni sertifika");
    alice.core.set_clock_offset(0);
    alice
        .core
        .directory(None)
        .await
        .expect("oturum yeni sertifikayla sürer");
    assert!(alice.core.restore_session().await.unwrap().is_some());
}

/// The administrator revokes the phone. It enrolls again and still has its messages.
async fn a_revoked_phone_enrolls_again(edge: &mut Edge, admin: &Admin, alice: &Phone, bob: &Phone) {
    let core = &alice.core;
    let contacts = core.directory(None).await.unwrap();
    let to = contacts
        .iter()
        .find(|c| Some(&c.device_id) == bob.me.device_id.as_ref())
        .unwrap();
    core.confirm_devices(vec![Approval {
        device_id: to.device_id.clone(),
        fingerprint: to.fingerprint.clone(),
    }])
    .await
    .unwrap();
    let conv = core
        .create_direct_chat(bob.me.user_id.clone())
        .await
        .unwrap()
        .conversation_id;
    core.send_message(conv.clone(), "eski telefon".into(), None, vec![])
        .await
        .unwrap();
    let old = alice.me.device_id.clone().unwrap();
    admin
        .expect(
            reqwest::Method::PATCH,
            &format!("/admin/devices/{old}"),
            Some(serde_json::json!({"action": "revoke"})),
            200,
        )
        .await
        .unwrap();
    until("oturum sonu", async || {
        let seen = alice.events.0.lock().unwrap();
        seen.iter()
            .any(|e| matches!(e, CoreEvent::SessionEnded { code: Some(_), .. }))
            .then_some(())
    })
    .await;
    assert_eq!(core.status().await.unwrap().step, SetupStep::Login);

    // Nothing is given up for an edge that is not there, and nobody else gets this history.
    let again = async |user: &str, code: String| {
        core.reenroll(code, user.into(), alice.password.clone(), "yeni".into())
            .await
    };
    let keys = alice.store.0.lock().unwrap().get("device-keys").cloned();
    edge.stop().unwrap();
    assert_eq!(code_of(again("alice", "kod".into()).await), "SERVER_UNREACHABLE");
    edge.start().await.unwrap();
    assert_eq!(code_of(again("mehmet", "kod".into()).await), "OTHER_USER");
    assert_eq!(alice.store.0.lock().unwrap().get("device-keys").cloned(), keys);
    assert_eq!(core.status().await.unwrap().step, SetupStep::Login);

    // The key of the platform store is lost as well.
    *alice.store.1.lock().unwrap() = Some("tls-key");
    let code = admin.enrollment_code(&alice.user_id).await.unwrap();
    let given_up = again("alice", code).await.unwrap();
    assert_ne!(given_up.device_id, old);
    let st = core.status().await.unwrap();
    assert_eq!((st.step, st.cert_state), (SetupStep::Awaiting, None));
    assert!(matches!(core.chats().await, Err(CoreError::NotLoggedIn)));

    // The user gives the waiting request up and starts over.
    let st = core.cancel_enrollment().await.unwrap();
    assert_eq!((st.step, st.device_id), (SetupStep::Enroll, None));
    assert_eq!(core.poll_enrollment().await.unwrap(), EnrollmentPoll::NotPending);
    assert!(core.cancel_enrollment().await.is_err());
    let as_other = core.enroll("kod".into(), "mehmet".into(), "parola".into(), "yeni".into());
    assert_eq!(code_of(as_other.await), "OTHER_USER");
    let code = admin.enrollment_code(&alice.user_id).await.unwrap();
    let info = core
        .enroll(code, "alice".into(), alice.password.clone(), "yeni".into())
        .await
        .unwrap();
    approve(admin, core, &info).await;
    let me = core.login("alice".into(), alice.password.clone()).await.unwrap();
    assert_eq!(me.device_id, Some(info.device_id));
    assert!(has(&core.open_chat(conv).await.unwrap(), "eski telefon"));
}

/// The user signs out while a login is still under way: the later wish counts.
async fn a_logout_during_a_login_wins(alice: &Phone) {
    let core = &alice.core;
    core.logout().await.unwrap();
    let out = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        core.logout().await
    };
    let (_, out) = tokio::join!(core.login("alice".into(), alice.password.clone()), out);
    out.unwrap();
    assert!(!core.status().await.unwrap().logged_in);
    assert!(matches!(core.chats().await, Err(CoreError::NotLoggedIn)));
    core.login("alice".into(), alice.password.clone()).await.unwrap();
    assert!(core.status().await.unwrap().logged_in);
}

/// The app returns to the foreground, the server answers slowly and the user signs out meanwhile.
async fn a_logout_during_a_restore_wins(edge: &Edge, alice: &Phone) {
    let core = &alice.core;
    let signal = |s: &str| {
        let pid = edge.pid().unwrap().to_string();
        assert!(
            std::process::Command::new("kill")
                .args([s, &pid])
                .status()
                .unwrap()
                .success()
        );
    };
    signal("-STOP");
    let out = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let go_on = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            signal("-CONT");
        };
        tokio::join!(core.logout(), go_on).0
    };
    let (restored, out) = tokio::join!(core.restore_session(), out);
    out.unwrap();
    assert!(restored.unwrap().is_none(), "the session is gone");
    assert!(!core.status().await.unwrap().logged_in);
    assert!(matches!(core.local_chats().await, Err(CoreError::NotLoggedIn)));
    core.login("alice".into(), alice.password.clone()).await.unwrap();
}

async fn enrollment_scenario(root: &Path) {
    let mut edge = Edge::new(root).unwrap();
    edge.setup().unwrap();
    edge.start().await.unwrap();
    let admin = Admin::login(&edge).await.unwrap();
    let alice = phone(&edge, &admin, root, "alice").await;
    let bob = phone(&edge, &admin, root, "bob").await;
    let cert = root.join("phones/profiles/alice/device.crt.pem");
    a_login_renews_the_certificate(&alice, &cert).await;
    a_logout_during_a_login_wins(&alice).await;
    a_logout_during_a_restore_wins(&edge, &alice).await;
    a_revoked_phone_enrolls_again(&mut edge, &admin, &alice, &bob).await;
    edge.stop().unwrap();
}

/// On an own small APFS image (like the A8 cases): the edge's free-space readiness check must not
/// depend on how full the developer's disk is.
fn on_own_disk(name: &str, scenario: impl AsyncFnOnce(&Path)) {
    let disk = guide_system::disk::DiskImage::create(&format!("{name}-{}", std::process::id())).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(scenario(&disk.path().join("run")));
    drop(disk);
}

#[test]
fn mobile_core_against_a_real_edge() {
    on_own_disk("mobile-e2e", scenario);
}

#[test]
fn a_lost_connection_costs_nothing() {
    on_own_disk("mobile-net", connection_scenario);
}

#[test]
fn certificate_renewal_and_a_second_enrollment() {
    on_own_disk("mobile-enroll", enrollment_scenario);
}
