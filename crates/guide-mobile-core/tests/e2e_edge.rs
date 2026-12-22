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

#[derive(Default)]
struct FakeStore(Mutex<HashMap<String, Vec<u8>>>);

impl SecretStore for FakeStore {
    fn get(&self, item: String) -> Result<Option<Vec<u8>>, SecretStoreError> {
        Ok(self.0.lock().unwrap().get(&item).cloned())
    }
    fn set(&self, item: String, value: Vec<u8>) -> Result<(), SecretStoreError> {
        self.0.lock().unwrap().insert(item, value);
        Ok(())
    }
    fn delete(&self, item: String) -> Result<(), SecretStoreError> {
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
    password: String,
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
    let listed = admin.device_fingerprint(&info.device_id).await.unwrap();
    assert_eq!(info.device_fingerprint.replace(' ', ""), listed);
    admin.approve(&info.device_id).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match core.poll_enrollment().await.unwrap() {
            EnrollmentPoll::Approved => break,
            EnrollmentPoll::Pending if Instant::now() < deadline => tokio::time::sleep(Duration::from_secs(1)).await,
            other => panic!("{name}: yoklama {other:?}"),
        }
    }
    assert_eq!(core.status().await.unwrap().step, SetupStep::Login);
    let me = core.login(name.into(), password.clone()).await.unwrap();
    assert_eq!(me.device_id.as_deref(), Some(info.device_id.as_str()));
    assert!(core.status().await.unwrap().logged_in);
    Phone {
        core,
        store,
        events,
        me,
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
    let dest = root.join("alice-indirilen");
    std::fs::create_dir_all(&dest).unwrap();
    let got = alice
        .core
        .accept_transfer(sent.transfer_id.clone(), dest.display().to_string(), vec![])
        .await
        .unwrap();
    assert_eq!(std::fs::read(&got.path).unwrap(), body);
    assert!(got.receipt_sent);
    until("bob teslim", async || {
        let l = bob.core.transfers().await.unwrap();
        l.outbox
            .iter()
            .any(|t| t.transfer_id == id && t.state == "DELIVERED")
            .then_some(())
    })
    .await;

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
    assert_eq!(alice.core.reject_transfer(id2).await.unwrap().state, "REJECTED");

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
        c.iter().any(|c| c.conversation_id == conv && c.unread > 0).then_some(c)
    })
    .await;
    assert!(chats.iter().any(|c| c.last_text.as_deref() == Some("merhaba alice")));
    let msgs = alice.core.open_chat(conv.clone()).await.unwrap();
    assert_eq!(msgs.last().map(|m| m.text.as_str()), Some("merhaba alice"));
    assert!(!msgs.last().unwrap().outgoing);

    // Alice has never confirmed bob's device: the reply asks first.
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
    let back = until("bob yanıt", async || {
        let v = bob.core.open_chat(conv.clone()).await.unwrap();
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
        let v = bob.core.open_chat(conv.clone()).await.unwrap();
        v.into_iter()
            .find(|x| x.message_id == m.message_id && x.status == MessageStatus::Read)
    })
    .await;
    assert!(read.read_by_all && read.read_count == 1 && read.recipient_users == 1);
    assert!(bob.core.mark_chat_read(conv.clone()).await.unwrap());
    until("alice okundu", async || {
        let v = alice.core.open_chat(conv.clone()).await.unwrap();
        v.into_iter().find(|x| x.text == "selam bob" && x.read_by_all)
    })
    .await;
    // Alice turns it off: she no longer sees bob's read state either.
    let off = alice.core.set_read_receipts(false).await.unwrap();
    assert!(!off.enabled && off.organization_enabled);
    let hidden = alice.core.open_chat(conv.clone()).await.unwrap();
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
        let v = alice.core.open_chat(gid.clone()).await.unwrap();
        v.into_iter().find(|m| m.text == "ek")
    })
    .await;
    assert_eq!(seen.transfer_ids, shared.transfer_ids);
    alice.core.leave_chat(gid.clone()).await.unwrap();
    assert!(
        !alice
            .core
            .chats()
            .await
            .unwrap()
            .iter()
            .any(|c| c.conversation_id == gid)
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
            .any(|e| matches!(e, CoreEvent::SessionEnded { error: None }))
    );
    edge.stop().unwrap();
}

#[test]
fn mobile_core_against_a_real_edge() {
    // Own small APFS image (like the A8 cases): the edge's free-space readiness check must not
    // depend on how full the developer's disk is.
    let disk = guide_system::disk::DiskImage::create(&format!("mobile-e2e-{}", std::process::id())).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(scenario(&disk.path().join("run")));
    drop(disk);
}
