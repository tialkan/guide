//! `Guide` against a scripted edge: what goes out, and what stays on this device.

use std::sync::Mutex as Shared;

use serde_json::{Value, json};

use super::*;
use crate::api::tests::{json as answer, serve};
use crate::keystore::mem::MemKeyStore;
use crate::tests::{Fixture, key, seal_fixture};

/// Looks at a request (`METHOD /path`, body) before the script does. What it returns is sent as it
/// is; an empty answer cuts the connection.
type React = Box<dyn FnMut(&str, &str) -> Option<Vec<u8>> + Send>;
type Answers = Arc<Shared<Vec<(String, u16, Value)>>>;

/// A signed-in recipient of the fixture's file.
struct Edge {
    f: Fixture,
    id: Uuid,
    /// `(start of "METHOD /path", status, body)`; the last match counts.
    answers: Answers,
    react: Arc<Shared<Option<React>>>,
    seen: Arc<Shared<Vec<String>>>,
    guide: Guide,
}

impl Edge {
    async fn new() -> Self {
        Self::with_file(300_000, "maaş-bordrosu.pdf").await
    }

    async fn with_file(size: usize, name: &str) -> Self {
        let (f, _) = seal_fixture(size, name);
        let id = f.env.body.header.transfer_id;
        let answers = Answers::default();
        let seen: Arc<Shared<Vec<String>>> = Default::default();
        let react: Arc<Shared<Option<React>>> = Default::default();
        let (a, s, r) = (answers.clone(), seen.clone(), react.clone());
        let (url, ca) = serve(move |line, body| {
            s.lock().unwrap().push(line.to_owned());
            if let Some(own) = r.lock().unwrap().as_mut().and_then(|f| f(line, body)) {
                return own;
            }
            match a.lock().unwrap().iter().rfind(|(l, ..)| line.starts_with(l)) {
                Some((_, status, body)) => answer(*status, body),
                None => answer(404, json!({"code": "not_found", "requestId": "r", "retryable": false})),
            }
            .into_bytes()
        })
        .await;
        let ca_path = f.root.join("ca.pem");
        std::fs::write(&ca_path, ca).unwrap();
        let profile = Profile::open_in(&f.root, "bob").unwrap();
        let h = &f.env.body.header;
        let mut config = Guide::init(&profile, &url, &ca_path).unwrap();
        config.user_id = Some(h.recipient_user_id);
        config.device_id = Some(f.rdev);
        profile.save_config(&config).unwrap();
        let store = Arc::new(MemKeyStore::default());
        let keys = key("recipient");
        store.put(ITEM_DEVICE_KEYS, &keys.to_pkcs8_bundle()).unwrap();
        store.put(ITEM_REFRESH, b"R").unwrap();
        let guide = Guide::open(profile, store).await.unwrap();
        let e = Self {
            id,
            answers,
            react,
            seen,
            guide,
            f,
        };
        e.on(
            "POST /auth/refresh",
            200,
            json!({"accessToken": "a", "refreshToken": "R", "accessExpiresAt": "2099-01-01T00:00:00Z", "refreshExpiresAt": "2099-01-01T00:00:00Z"}),
        );
        e.on(&format!("GET /transfers/{id}"), 200, json!(e.view()));
        e.on(&format!("GET /transfers/{id}/envelope"), 200, json!(e.f.env));
        let s = key("sender");
        e.on(
            "GET /devices/",
            200,
            json!({"signPublicKey": s.sign_public_b64(), "wrapPublicKey": s.wrap_public_b64()}),
        );
        e
    }

    fn on(&self, line: &str, status: u16, body: Value) {
        self.answers.lock().unwrap().push((line.into(), status, body));
    }

    fn react(&self, f: impl FnMut(&str, &str) -> Option<Vec<u8>> + Send + 'static) {
        *self.react.lock().unwrap() = Some(Box::new(f));
    }

    fn view(&self) -> TransferView {
        let h = &self.f.env.body.header;
        TransferView {
            transfer_id: self.id,
            state: TransferState::Queued,
            route: Route::None,
            version: 5,
            sender_user_id: h.sender_user_id,
            sender_device_id: h.sender_device_id,
            sender_key_version: 1,
            recipient_user_id: h.recipient_user_id,
            recipient_device_id: h.recipient_device_id,
            recipient_key_version: 1,
            size_bytes: h.size_bytes,
            chunk_count: h.chunk_count,
            created_at: "2026-12-01T00:00:00Z".into(),
            expires_at: h.expires_at.clone(),
            reason: None,
            stored_chunks: vec![],
        }
    }

    /// Our own device and the one of the fixture's sender, as the directory lists them.
    fn pair(&self) -> [DirectoryEntry; 2] {
        let h = &self.f.env.body.header;
        [
            listed(h.recipient_user_id, self.f.rdev, &key("recipient")),
            listed(h.sender_user_id, h.sender_device_id, &key("sender")),
        ]
    }

    /// A direct chat with the fixture's sender, whose device is confirmed.
    fn chat(&self) -> Uuid {
        let conv = Uuid::new_v4();
        let peer = &self.pair()[1];
        self.guide.note_peers(|p| p.chosen(conv, peer.user_id)).unwrap();
        let mut trust = TrustStore::default();
        trust.confirm(peer);
        trust.save(&self.guide.profile.trust_path()).unwrap();
        self.lists(conv, conv, &self.pair());
        conv
    }

    /// Asked for the devices of `conv`, the edge answers with `devices` of `answered`.
    fn lists(&self, conv: Uuid, answered: Uuid, devices: &[DirectoryEntry]) {
        self.on(
            &format!("GET /conversations/{conv}/devices"),
            200,
            json!({"conversationId": answered, "version": 3, "devices": devices}),
        );
    }

    fn asked(&self, line: &str) -> bool {
        self.seen.lock().unwrap().iter().any(|l| l.starts_with(line))
    }

    fn entry(&self, stage: Stage) -> JournalEntry {
        JournalEntry {
            transfer_id: self.id,
            dest_dir: self.f.dest.clone(),
            stage,
            envelope_hash: self.f.env.envelope_hash.clone(),
            file_name: None,
            temp_path: None,
            final_path: None,
            temp_identity: None,
            size_bytes: 300_000,
            file_hash: None,
            receipt: None,
            updated_at: String::new(),
        }
    }
}

fn listed(user_id: Uuid, device_id: Uuid, k: &DeviceKeys) -> DirectoryEntry {
    DirectoryEntry {
        user_id,
        display_name: "Ayşe".into(),
        device_id,
        device_name: "Mac".into(),
        key_version: 1,
        sign_public_key: k.sign_public_b64(),
        wrap_public_key: k.wrap_public_b64(),
        fingerprint: k.fingerprint(),
    }
}

fn ids(l: &[TransferView]) -> Vec<Uuid> {
    l.iter().map(|t| t.transfer_id).collect()
}

/// The newest page is full; two older transfers are still open.
#[tokio::test]
async fn open_transfers_behind_the_newest_page_are_listed() {
    let e = Edge::new().await;
    let made = |state| TransferView {
        transfer_id: Uuid::new_v4(),
        state,
        ..e.view()
    };
    let (done, up, down) = (
        made(TransferState::Delivered),
        made(TransferState::Uploading),
        made(TransferState::Queued),
    );
    let page = |t: &[&TransferView], next: Option<&str>| json!({"items": t, "nextCursor": next});
    e.on("GET /transfers?", 200, page(&[], None));
    for dir in ["incoming", "outgoing"] {
        let l = format!("GET /transfers?limit={MAX_PAGE_LIMIT}&direction={dir}");
        e.on(&l, 200, page(&[&done], Some("c1")));
        e.on(&format!("{l}&state="), 200, page(&[], None));
        // An edge that never ends its pages must not hold the client.
        e.on(&format!("{l}&state=UPLOADING"), 200, page(&[&up], Some("c2")));
        e.on(&format!("{l}&state=QUEUED"), 200, page(&[], Some("c3")));
        e.on(&format!("{l}&state=QUEUED&cursor=c3"), 200, page(&[&down], None));
    }
    let want = [&done, &up, &down].map(|t| t.transfer_id);
    assert_eq!(ids(&e.guide.inbox().await.unwrap()), want);
    assert_eq!(ids(&e.guide.outbox().await.unwrap()), want);
}

#[tokio::test]
async fn a_version_difference_never_rejects_the_transfer() {
    let mut e = Edge::new().await;
    let mut newer = json!(e.f.env);
    newer["body"]["header"]["protocol"] = json!(PROTOCOL_VERSION + 1);
    newer["body"]["yeniAlan"] = json!(1);
    let line = format!("GET /transfers/{}/envelope", e.id);
    e.on(&line, 200, newer);
    let r = e.guide.receive(e.id, &e.f.dest).await;
    assert!(matches!(r, Err(ClientError::UnsupportedVersion)), "{r:?}");
    // The file is sealed to a key this device does not hold (any more).
    e.on(&line, 200, json!(e.f.env));
    e.guide.config.key_version = 2;
    let r = e.guide.receive(e.id, &e.f.dest).await;
    assert!(
        matches!(r, Err(ClientError::LocalKeyVersion { wanted: 1, held: 2 })),
        "{r:?}"
    );
    assert!(!e.asked(&format!("POST /transfers/{}", e.id)), "{:?}", e.seen);
}

#[tokio::test]
async fn the_edge_decides_whether_a_transfer_has_expired() {
    let e = Edge::new().await;
    let v = TransferView {
        expires_at: "2020-01-01T00:00:00Z".into(),
        ..e.view()
    };
    Guide::check_open(&v, e.f.rdev).unwrap();
}

#[tokio::test]
async fn a_closed_transfer_is_cleaned_up_without_its_folder() {
    let e = Edge::new().await;
    let sidecar = e.guide.recv_sidecar(e.id);
    let gone = e.f.root.join("çıkarılan-disk");
    let waiting = |e: &Edge| {
        std::fs::create_dir_all(&sidecar).unwrap();
        std::fs::write(sidecar.join("x"), b"x").unwrap();
        let mut j = e.guide.journal().unwrap();
        j.put(e.entry(Stage::Downloading)).unwrap();
    };
    waiting(&e);
    // Still open: the progress waits for the folder.
    assert!(e.guide.receive(e.id, &gone).await.is_err());
    assert!(sidecar.exists() && e.guide.journal().unwrap().get(e.id).is_some());
    let closed = TransferView {
        state: TransferState::Cancelled,
        ..e.view()
    };
    e.on(&format!("GET /transfers/{}", e.id), 200, json!(closed));
    assert!(e.guide.receive(e.id, &gone).await.is_err());
    assert!(!sidecar.exists() && e.guide.journal().unwrap().get(e.id).is_none());
}

/// A sender is judged before anything is downloaded, by the same rule as after it.
#[tokio::test]
async fn the_sender_of_a_waiting_file_is_known_before_the_download() {
    let e = Edge::new().await;
    let h = e.f.env.body.header.clone();
    let page = json!({"items": [e.view()], "nextCursor": null});
    e.on("GET /transfers?", 200, page);
    let listed = DirectoryEntry {
        user_id: h.sender_user_id,
        display_name: "Ayşe".into(),
        device_id: h.sender_device_id,
        device_name: "Mac".into(),
        key_version: 1,
        sign_public_key: String::new(),
        wrap_public_key: String::new(),
        fingerprint: String::new(),
    };
    e.on("GET /directory", 200, json!([listed]));
    let standing = async || e.guide.incoming().await.unwrap()[0].sender_trust;
    assert_eq!(standing().await, SenderTrust::New);
    let p = e.guide.incoming_trust(e.id).await.unwrap().unwrap();
    assert_eq!((p.status, p.entry.display_name.as_str()), (TrustStatus::New, "Ayşe"));
    assert_eq!(p.entry.fingerprint, key("sender").fingerprint());
    let mut store = TrustStore::default();
    store.confirm(&p.entry);
    store.save(&e.guide.profile.trust_path()).unwrap();
    assert_eq!(standing().await, SenderTrust::Known);
    assert!(e.guide.incoming_trust(e.id).await.unwrap().is_none());
    // Approved while the directory is silent: no made-up name is recorded, or the real one would
    // look like a change later.
    e.on(
        "GET /directory",
        503,
        json!({"code": "x", "requestId": "r", "retryable": false}),
    );
    std::fs::remove_file(e.guide.profile.trust_path()).unwrap();
    let yes = [(h.sender_device_id, key("sender").fingerprint())];
    e.guide.check_sender(&h, &yes).await.unwrap();
    let store = TrustStore::load(&e.guide.profile.trust_path()).unwrap();
    assert_eq!(store.devices[&h.sender_device_id].name, None);
    // The same device in someone else's name.
    let mut store = TrustStore::default();
    store.confirm(&DirectoryEntry {
        user_id: Uuid::new_v4(),
        ..p.entry
    });
    store.save(&e.guide.profile.trust_path()).unwrap();
    assert_eq!(standing().await, SenderTrust::Changed);
    let p = e.guide.incoming_trust(e.id).await.unwrap().unwrap();
    assert_eq!(p.status, TrustStatus::Changed);
    assert!(!e.asked(&format!("GET /transfers/{}/chunks", e.id)));
    assert!(!e.asked(&format!("GET /transfers/{}/envelope", e.id)));
}

#[tokio::test]
async fn delivered_means_the_recipient_signed_it() {
    let e = Edge::new().await;
    let done = TransferView {
        state: TransferState::Delivered,
        ..e.view()
    };
    let receipt = |by: &str| {
        let r = crate::recv::make_receipt(&key(by), &e.f.env, e.f.rdev, "2026-12-16T10:00:00Z".into()).unwrap();
        json!({"transferId": e.id, "state": "DELIVERED", "receipt": r, "receivedAt": "2026-12-16T10:00:00Z", "keyVersion": 1})
    };
    let sent = TransferMeta {
        peer_device_id: Some(e.f.rdev),
        envelope_hash: Some(e.f.env.envelope_hash.clone()),
        recipient_sign_key: Some(key("recipient").sign_public_b64()),
        ..TransferMeta::new(e.id, LocalDirection::Out, "a.txt".into(), "2026-12-16T10:00:00Z".into())
    };
    let check = async || {
        e.guide.verify_receipts(std::slice::from_ref(&done)).await;
        e.guide.local_state().unwrap().transfers[&e.id].receipt
    };
    // Sent by v0.1.1: nothing to compare with, and no error.
    let old = TransferMeta {
        envelope_hash: None,
        recipient_sign_key: None,
        ..sent.clone()
    };
    let line = format!("GET /transfers/{}/receipt", e.id);
    e.on(&line, 200, receipt("recipient"));
    e.guide.record_transfer(old).unwrap();
    assert_eq!(check().await, None);
    assert!(!e.asked(&line));
    e.guide.record_transfer(sent.clone()).unwrap();
    assert_eq!(check().await, Some(ReceiptCheck::Verified));
    e.guide.record_transfer(sent.clone()).unwrap();
    e.on(&line, 200, receipt("sender"));
    assert_eq!(check().await, Some(ReceiptCheck::Invalid));
    // Not to be had: open, asked again next time.
    e.guide.record_transfer(sent).unwrap();
    e.on(
        &line,
        404,
        json!({"code": "not_found", "requestId": "r", "retryable": false}),
    );
    assert_eq!(check().await, None);
}

#[tokio::test]
async fn the_journal_forgets_the_name_of_a_delivered_file() {
    let e = Edge::new().await;
    let saved = e.f.dest.join("maaş-bordrosu.pdf");
    std::fs::write(&saved, b"x").unwrap();
    // As v0.1.1 left it.
    let mut j = e.guide.journal().unwrap();
    j.put(JournalEntry {
        file_name: Some("maaş-bordrosu.pdf".into()),
        final_path: Some(saved.clone()),
        temp_path: Some(e.f.dest.join("t.part")),
        file_hash: Some("ab".repeat(32)),
        ..e.entry(Stage::ReceiptSent)
    })
    .unwrap();
    e.guide.retire_delivered();
    let raw = std::fs::read_to_string(e.guide.profile.journal_path()).unwrap();
    assert!(raw.contains(&e.id.to_string()));
    for word in ["bordro", "maa", "/dest", "abab"] {
        assert!(!raw.contains(word), "{word}: {raw}");
    }
    let l = e.guide.received().unwrap();
    assert_eq!(l[0].final_path.as_ref(), Some(&saved));
    assert_eq!(l[0].dest_dir, e.f.dest);
    assert_eq!(l[0].file_name.as_deref(), Some("maaş-bordrosu.pdf"));
    assert_eq!(l[0].file_hash, Some("ab".repeat(32)));
}

#[tokio::test]
async fn a_damaged_store_is_recovered_on_request_and_wiped_with_its_copies() {
    let e = Edge::new().await;
    let g = &e.guide;
    let path = g.profile.local_store_path();
    let sent = |name: &str| TransferMeta::new(Uuid::new_v4(), LocalDirection::Out, name.into(), now_rfc3339());
    g.record_transfer(sent("a")).unwrap();
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, [b"bozuk\n", &good[..]].concat()).unwrap();
    assert_eq!(g.local_state().unwrap_err().code(), "LOCAL_STORE");
    let r = g.recover_local_store().await.unwrap();
    assert_eq!((r.kept, r.skipped), (1, 1));
    assert_eq!(g.local_state().unwrap().transfers.len(), 1);
    let copy = r.saved_as.unwrap();
    assert!(copy.exists());
    g.wipe_local_messages(false).await.unwrap();
    assert!(!copy.exists() && g.local_state().unwrap().transfers.is_empty());
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn a_received_file_is_listed_under_the_name_it_is_saved_as() {
    let signed = format!(".Fatura.pdf{}.exe", " ".repeat(80));
    let e = Edge::with_file(0, &signed).await;
    e.on(
        &format!("POST /transfers/{}/lease", e.id),
        200,
        json!({"leaseId": Uuid::new_v4(), "kind": "download", "expiresAt": "2099-01-01T00:00:00Z", "version": 6}),
    );
    let o = e.guide.receive(e.id, &e.f.dest).await.unwrap();
    assert!(!o.receipt_sent);
    assert_eq!(names_in(&e.f.dest), ["_Fatura.pdf .exe"]);
    assert_eq!(
        e.guide.local_state().unwrap().transfers[&e.id].file_name,
        "_Fatura.pdf .exe"
    );
}

/// Where neither links nor renames work the file is copied. A crash in the middle leaves half a
/// file under the final name.
#[tokio::test]
async fn a_copy_cut_short_is_replaced_by_the_whole_file() {
    let e = Edge::new().await;
    let whole = std::fs::read(e.f.root.join("src.bin")).unwrap();
    let hash = guide_crypto::sha256_b64(&whole);
    let (tmp, half) = (e.f.dest.join(".guide-x.part"), e.f.dest.join("maaş-bordrosu.pdf"));
    std::fs::write(&tmp, &whole).unwrap();
    std::fs::write(&half, &whole[..1000]).unwrap();
    let mut j = e.guide.journal().unwrap();
    j.put(JournalEntry {
        file_name: Some("maaş-bordrosu.pdf".into()),
        temp_path: Some(tmp),
        final_path: Some(half.clone()),
        temp_identity: publish::identity(&half),
        file_hash: Some(hash),
        ..e.entry(Stage::Verified)
    })
    .unwrap();
    let o = e.guide.resume_receive(e.id).await.unwrap().unwrap();
    assert_eq!(o.path, half);
    assert_eq!(names_in(&e.f.dest), ["maaş-bordrosu.pdf"]);
    assert_eq!(std::fs::read(&half).unwrap(), whole);
}

/// Between the crash and the restart the user wrote a file of their own into the unfinished one.
#[tokio::test]
async fn a_file_changed_since_the_crash_is_kept_and_ours_saved_beside_it() {
    let e = Edge::new().await;
    let whole = std::fs::read(e.f.root.join("src.bin")).unwrap();
    let (tmp, theirs) = (e.f.dest.join(".guide-x.part"), e.f.dest.join("maaş-bordrosu.pdf"));
    std::fs::write(&tmp, &whole).unwrap();
    std::fs::write(&theirs, "notlarım").unwrap();
    let mut j = e.guide.journal().unwrap();
    j.put(JournalEntry {
        file_name: Some("maaş-bordrosu.pdf".into()),
        temp_path: Some(tmp),
        final_path: Some(theirs.clone()),
        temp_identity: publish::identity(&theirs),
        file_hash: Some(guide_crypto::sha256_b64(&whole)),
        ..e.entry(Stage::Verified)
    })
    .unwrap();
    let o = e.guide.resume_receive(e.id).await.unwrap().unwrap();
    assert_eq!(std::fs::read_to_string(&theirs).unwrap(), "notlarım");
    assert_eq!(names_in(&e.f.dest), ["maaş-bordrosu (1).pdf", "maaş-bordrosu.pdf"]);
    assert_eq!(std::fs::read(&o.path).unwrap(), whole);
}

#[tokio::test]
async fn wiping_leaves_no_history_and_keeps_confirmed_devices() {
    let e = Edge::new().await;
    let g = &e.guide;
    let old = g.local_store().unwrap();
    g.record_transfer(TransferMeta::new(
        e.id,
        LocalDirection::In,
        "a.txt".into(),
        "2026-12-16T10:00:00Z".into(),
    ))
    .unwrap();
    let copy = std::fs::read(old.path()).unwrap();
    g.journal().unwrap().put(e.entry(Stage::ReceiptSent)).unwrap();
    std::fs::write(g.profile.trust_path(), b"{}").unwrap();
    std::fs::write(g.profile.cursors_path(), b"{}").unwrap();
    std::fs::create_dir_all(g.recv_sidecar(e.id)).unwrap();
    g.wipe_local_messages(false).await.unwrap();
    for p in [
        g.profile.local_store_path(),
        g.profile.journal_path(),
        g.profile.cursors_path(),
    ] {
        assert!(!p.exists(), "{}", p.display());
    }
    assert_eq!(std::fs::read_dir(g.profile.tmp_dir()).unwrap().count(), 0);
    assert!(g.profile.trust_path().exists());
    assert!(g.local_state().unwrap().transfers.is_empty());
    // A copy of the old file (a backup, freed flash cells) is not readable with what is left.
    std::fs::write(g.profile.local_store_path(), copy).unwrap();
    let left = LocalStore::open(g.profile.local_store_path(), &*g.store).and_then(|s| s.load());
    assert!(left.is_err() || left.unwrap().transfers.is_empty());
    std::fs::remove_dir_all(g.profile.tmp_dir()).unwrap();
    g.wipe_local_messages(true).await.unwrap();
    assert!(!g.profile.trust_path().exists());
}

#[tokio::test]
async fn unverifiable_messages_are_counted() {
    let e = Edge::new().await;
    assert_eq!(e.guide.failed_message_count().unwrap(), 0);
    let failed = LocalRecord::Failed {
        message_id: Uuid::new_v4(),
        code: "OWN_KEY_MISMATCH".into(),
    };
    e.guide.local_store().unwrap().append(&[failed]).unwrap();
    assert_eq!(e.guide.failed_message_count().unwrap(), 1);
}

/// A laptop on a guest network: `watch` waits for the way back instead of ending.
#[tokio::test]
async fn watch_outlasts_a_refused_address() {
    let e = Edge::new().await;
    let refused = json!({"code": "address_not_allowed", "requestId": "r", "retryable": false});
    e.on("POST /auth/refresh", 403, refused);
    let wait = tokio::time::timeout(Duration::from_secs(4), e.guide.watch(None)).await;
    assert!(wait.is_err(), "{wait:?}");
    let ended = json!({"code": "session_ended", "requestId": "r", "retryable": false});
    e.on("POST /auth/refresh", 401, ended);
    let end = tokio::time::timeout(Duration::from_secs(10), e.guide.watch(None)).await;
    assert!(end.unwrap().unwrap_err().ends_session());
}

/// Two computers wait behind one address and the edge asks one of them to slow down.
#[tokio::test]
async fn waiting_for_the_approval_outlasts_a_busy_edge() {
    let mut e = Edge::new().await;
    e.guide.store.put(ITEM_ENROLLMENT_ID, b"E").unwrap();
    e.guide.store.put(ITEM_POLL_SECRET, b"S").unwrap();
    const POLL: &str = "GET /devices/enrollment/E";
    let busy = json!({"code": "rate_limited", "requestId": "r", "retryable": true});
    e.on(POLL, 429, busy);
    let (answers, seen) = (e.answers.clone(), e.seen.clone());
    tokio::spawn(async move {
        while seen.lock().unwrap().iter().filter(|l| l.starts_with(POLL)).count() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let answer = json!({"state": "REJECTED"});
        answers.lock().unwrap().push((POLL.into(), 200, answer));
    });
    let step = Duration::from_millis(10);
    let end = e.guide.wait_enrollment(step, Duration::from_secs(60)).await;
    assert_eq!(end.unwrap(), EnrollmentState::Rejected);
    // An answer that will not change ends the wait.
    e.guide.store.put(ITEM_ENROLLMENT_ID, b"X").unwrap();
    e.guide.store.put(ITEM_POLL_SECRET, b"S").unwrap();
    assert!(e.guide.wait_enrollment(step, Duration::from_secs(60)).await.is_err());
}

/// Refuses the next `n` writes.
struct Flaky(MemKeyStore, Shared<u32>);

impl KeyStore for Flaky {
    fn get(&self, item: &str) -> Result<Option<guide_crypto::zeroize::Zeroizing<Vec<u8>>>> {
        self.0.get(item)
    }
    fn put(&self, item: &str, secret: &[u8]) -> Result<()> {
        let mut n = self.1.lock().unwrap();
        if *n > 0 {
            *n -= 1;
            return Err(ClientError::KeyStore("kilitli".into()));
        }
        self.0.put(item, secret)
    }
    fn delete(&self, item: &str) -> Result<()> {
        self.0.delete(item)
    }
    fn describe(&self) -> &'static str {
        "test"
    }
}

#[tokio::test(start_paused = true)]
async fn a_refresh_token_the_key_store_refused_is_not_lost() {
    let store = Arc::new(Flaky(MemKeyStore::default(), Shared::new(0)));
    let saved = || store.0.get(ITEM_REFRESH).unwrap().map(|b| b.to_vec());
    let t = RefreshToken::new(store.clone());
    t.save(Some("R1"));
    *store.1.lock().unwrap() = 2;
    // The edge has already replaced R1: offering it again would end the session as stolen.
    t.save(Some("R2"));
    assert_eq!(saved().unwrap(), b"R1");
    assert_eq!(t.load().as_deref(), Some("R2"));
    // Written later without anybody asking.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(saved().unwrap(), b"R2");
    *store.1.lock().unwrap() = 1;
    t.save(Some("R3"));
    t.save(None);
    assert_eq!((t.load(), saved()), (None, None));
}

/// A download the user started may take an hour; after a reconnect the event pump has to start
/// all the same.
#[tokio::test]
async fn a_running_download_does_not_hold_up_a_reconnect() {
    let e = Edge::new().await;
    let download = e.guide.journal_lock.lock().await;
    let ready = tokio::time::timeout(Duration::from_secs(20), e.guide.backlog(None)).await;
    assert!(ready.is_ok());
    drop(download);
}

/// The certificate ran out on an open connection. A new session would not help, a new enrollment
/// does.
#[tokio::test]
async fn an_expired_certificate_is_not_a_lost_session() {
    let e = Edge::new().await;
    let g = &e.guide;
    g.api.access_token().await.unwrap();
    e.seen.lock().unwrap().clear();
    let no = json!({"code": "certificate_expired", "requestId": "r", "retryable": false});
    for line in ["GET /", "POST /"] {
        e.on(line, 401, no.clone());
    }
    let end = tokio::time::timeout(Duration::from_secs(10), g.watch(None)).await;
    assert_eq!(end.unwrap().unwrap_err().code(), "CERT_EXPIRED");
    e.seen.lock().unwrap().clear();
    assert_eq!(g.directory(None).await.unwrap_err().code(), "CERT_EXPIRED");
    assert_eq!(*e.seen.lock().unwrap(), ["GET /directory"]);
    let refused = g.api.refresh_now("a").await.unwrap_err();
    assert!(refused.code() == "CERT_EXPIRED" && !refused.ends_session());
    assert!(g.store.get(ITEM_REFRESH).unwrap().is_some());
}

/// The history is erased while a receipt is being fetched.
#[tokio::test]
async fn a_receipt_check_brings_no_erased_record_back() {
    let e = Edge::new().await;
    let done = TransferView {
        state: TransferState::Delivered,
        ..e.view()
    };
    let line = format!("GET /transfers/{}/receipt", e.id);
    let r = crate::recv::make_receipt(&key("recipient"), &e.f.env, e.f.rdev, "2026-12-16T10:00:00Z".into()).unwrap();
    let r = json!({"transferId": e.id, "state": "DELIVERED", "receipt": r, "receivedAt": "2026-12-16T10:00:00Z", "keyVersion": 1});
    e.on(&line, 200, r);
    let sent = TransferMeta {
        peer_device_id: Some(e.f.rdev),
        envelope_hash: Some(e.f.env.envelope_hash.clone()),
        recipient_sign_key: Some(key("recipient").sign_public_b64()),
        ..TransferMeta::new(e.id, LocalDirection::Out, "a.txt".into(), "2026-12-16T10:00:00Z".into())
    };
    e.guide.record_transfer(sent).unwrap();
    let wipe = async {
        while !e.asked(&line) {
            tokio::task::yield_now().await;
        }
        e.guide.wipe_local_messages(false).await.unwrap();
    };
    tokio::join!(e.guide.verify_receipts(std::slice::from_ref(&done)), wipe);
    assert!(e.guide.local_state().unwrap().transfers.is_empty());
}

/// Unfinished downloads lie decrypted in the download folder, and only the journal knows them.
#[tokio::test]
async fn wiping_removes_unfinished_plaintext_and_keeps_saved_files() {
    let e = Edge::new().await;
    let part = |id: Uuid| e.f.dest.join(format!(".guide-{id}.part"));
    let (half, saved) = (Uuid::new_v4(), Uuid::new_v4());
    let kept = e.f.dest.join("a.txt");
    for p in [part(half), part(e.id), kept.clone()] {
        std::fs::write(p, b"gizli").unwrap();
    }
    let mut j = e.guide.journal().unwrap();
    for entry in [
        JournalEntry {
            transfer_id: half,
            ..e.entry(Stage::Downloading)
        },
        JournalEntry {
            temp_path: Some(part(e.id)),
            final_path: Some(e.f.dest.join("b.txt")),
            ..e.entry(Stage::Verified)
        },
        JournalEntry {
            transfer_id: saved,
            final_path: Some(kept.clone()),
            ..e.entry(Stage::Published)
        },
    ] {
        j.put(entry).unwrap();
    }
    e.guide.wipe_local_messages(false).await.unwrap();
    assert_eq!(names_in(&e.f.dest), ["a.txt"]);
}

/// Something of an older session still runs when the history is erased.
#[tokio::test]
async fn a_store_opened_before_the_history_was_erased_writes_no_more() {
    let e = Edge::new().await;
    let g = &e.guide;
    let sent = || TransferMeta::new(Uuid::new_v4(), LocalDirection::Out, "a".into(), now_rfc3339());
    let old = g.local_store().unwrap();
    old.append(&[LocalRecord::Transfer(sent())]).unwrap();
    g.wipe_local_messages(false).await.unwrap();
    assert!(old.append(&[LocalRecord::Transfer(sent())]).is_err());
    assert!(!g.profile.local_store_path().exists());
    g.record_transfer(sent()).unwrap();
    assert_eq!(g.local_state().unwrap().transfers.len(), 1);
}

/// The edge was out of reach at sign-out, and a request from before it is still under way.
#[tokio::test]
async fn a_late_refresh_does_not_bring_the_session_back() {
    let e = Edge::new().await;
    let g = &e.guide;
    let told = tokio::time::timeout(Duration::ZERO, g.logout()).await;
    assert!(told.is_err());
    g.store.delete(ITEM_REFRESH).unwrap();
    let _ = g.api.refresh_now("").await;
    assert!(g.store.get(ITEM_REFRESH).unwrap().is_none());
    // Signed in again on the same object: that session is kept.
    let pair = json!({"accessToken": "b", "refreshToken": "N", "accessExpiresAt": "2099-01-01T00:00:00Z", "refreshExpiresAt": "2099-01-01T00:00:00Z"});
    e.on("POST /auth/login", 200, pair);
    g.api.login("bob", "x").await.unwrap();
    assert_eq!(g.store.get(ITEM_REFRESH).unwrap().unwrap()[..], b"N"[..]);
    g.api.refresh_now("b").await.unwrap();
    assert_eq!(g.store.get(ITEM_REFRESH).unwrap().unwrap()[..], b"R"[..]);
}

/// The connection came back while the send itself still held the transfer, and then the send
/// failed. The app has told the user that the upload goes on by itself.
#[tokio::test]
async fn an_upload_that_was_busy_at_the_reconnect_is_looked_at_again() {
    let e = Edge::new().await;
    let dir = e.guide.profile.send_spool(e.id);
    std::fs::rename(&e.f.spool, &dir).unwrap();
    let driver = driver_of(&dir);
    let send = driver.lock().await;
    let online = tokio::sync::Notify::new();
    online.notify_one();
    let line = format!("GET /transfers/{}", e.id);
    let later = async {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        drop(send);
        tokio::time::pause();
        tokio::time::advance(UPLOAD_RETRY + Duration::from_secs(1)).await;
        tokio::time::resume();
        for _ in 0..100 {
            if e.asked(&line) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    };
    tokio::select! {
        never = e.guide.resume_uploads(&online) => match never {},
        seen = later => assert!(seen),
    }
}

/// Both chats and their devices are known and confirmed; only the answer belongs to the other one.
#[tokio::test]
async fn a_file_goes_only_to_the_devices_of_the_chat_it_was_shared_in() {
    let e = Edge::new().await;
    let (asked, other) = (e.chat(), e.chat());
    e.lists(asked, other, &e.pair());
    let src = e.f.root.join("src.bin");
    let r = e.guide.share_file_in_conversation(asked, &src, "", &[]).await;
    assert!(!e.asked("POST /transfers"), "{:?}", e.seen);
    assert_eq!(r.unwrap_err().code(), "STATE");
    assert_eq!(e.guide.conversation_trust(asked).await.unwrap_err().code(), "STATE");
}

/// Only our own second device is left in the chat.
#[tokio::test]
async fn a_direct_chat_without_a_device_of_the_other_person_takes_nothing() {
    let e = Edge::new().await;
    let conv = e.chat();
    let [me, _] = e.pair();
    let second = listed(me.user_id, Uuid::new_v4(), &DeviceKeys::generate());
    let mut trust = TrustStore::load(&e.guide.profile.trust_path()).unwrap();
    trust.confirm(&second);
    trust.save(&e.guide.profile.trust_path()).unwrap();
    let src = e.f.root.join("src.bin");
    for devices in [vec![me.clone(), second], vec![me]] {
        e.lists(conv, conv, &devices);
        let r = e.guide.share_file_in_conversation(conv, &src, "", &[]).await;
        assert_eq!(r.unwrap_err().code(), "RECIPIENT_WITHOUT_DEVICE");
        let r = e.guide.send_message(conv, "selam", None, vec![], &[]).await;
        assert_eq!(r.unwrap_err().code(), "RECIPIENT_WITHOUT_DEVICE");
    }
    assert!(
        !e.asked("POST /transfers") && !e.asked("POST /conversations"),
        "{:?}",
        e.seen
    );
}

/// An edge that gives one download permit at a time, takes it back six seconds after the last
/// renewal, and answers the first request for a chunk with `first`.
fn one_permit(e: &Edge, first: Vec<u8>) {
    let (chunk, mut first) = (spool::read_chunk(&e.f.spool, &e.f.env, 1).unwrap(), Some(first));
    let mut held: Option<(String, std::time::Instant)> = None;
    e.react(move |line, body| {
        if line.contains("/chunks/") {
            let whole = || {
                let head = format!(
                    "HTTP/1.1 200 X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    chunk.len()
                );
                [head.as_bytes(), &chunk].concat()
            };
            return Some(first.take().unwrap_or_else(whole));
        }
        if !line.ends_with("/lease") {
            return None;
        }
        let body: Value = serde_json::from_str(body).unwrap();
        let asked = body["leaseId"].as_str().map(str::to_owned);
        let taken = held.as_ref().filter(|(_, at)| at.elapsed() < Duration::from_secs(6));
        if taken.is_some_and(|(id, _)| asked.as_ref() != Some(id)) {
            let no = json!({"code": "lease_held", "requestId": "r", "retryable": false});
            return Some(answer(409, no).into_bytes());
        }
        let id = asked.unwrap_or_else(|| Uuid::new_v4().to_string());
        held = Some((id.clone(), std::time::Instant::now()));
        let l = json!({"leaseId": id, "kind": "download", "expiresAt": "2099-01-01T00:00:00Z", "version": 6});
        Some(answer(200, l).into_bytes())
    });
}

fn permits_asked(e: &Edge) -> usize {
    let line = format!("POST /transfers/{}/lease", e.id);
    e.seen.lock().unwrap().iter().filter(|l| **l == line).count()
}

/// The edge no longer accepts the permit for a chunk; until it ends, no other one is given.
#[tokio::test]
async fn a_new_permit_does_not_wait_for_the_renewals_of_the_old_one() {
    let e = Edge::new().await;
    let lost = json!({"code": "lease_lost", "requestId": "r", "retryable": false});
    one_permit(&e, answer(409, lost).into_bytes());
    let o = e.guide.receive(e.id, &e.f.dest).await.unwrap();
    assert_eq!(std::fs::metadata(o.path).unwrap().len(), 300_000);
}

#[tokio::test]
async fn a_cut_connection_goes_on_with_the_permit_that_still_runs() {
    let mut e = Edge::new().await;
    Arc::get_mut(&mut e.guide.api).unwrap().try_once();
    one_permit(&e, vec![]);
    let started = std::time::Instant::now();
    e.guide.receive(e.id, &e.f.dest).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(permits_asked(&e), 1);
}

/// The issuing CA was replaced after the certificate was signed, and the edge sends the new one.
#[tokio::test]
async fn a_certificate_is_installed_only_with_the_ca_that_signed_it() {
    let mut e = Edge::new().await;
    let root = guide_pki::Ca::generate_root("Kurum").unwrap();
    let [old, new] = [(); 2].map(|()| root.issue_intermediate("Kurum Cihaz", &["guide.test"], 90).unwrap());
    let approved = |csr: &str, chain: &str| {
        let leaf = old.sign_device_csr(csr, "x").unwrap().cert_pem;
        json!({"state": "APPROVED", "certificatePem": leaf, "chainPem": chain})
    };
    let installed = |e: &Edge| std::fs::read(e.guide.profile.cert_path()).ok();
    let (key, csr) = tls::generate_tls_key_and_csr("x").unwrap();
    e.guide.store.put(ITEM_TLS_KEY, &key).unwrap();
    e.guide.store.put(ITEM_ENROLLMENT_ID, b"E").unwrap();
    e.guide.store.put(ITEM_POLL_SECRET, b"S").unwrap();
    const POLL: &str = "GET /devices/enrollment/E";
    for wrong in [new.chain_pem.clone(), root.cert_pem.clone(), String::new()] {
        e.on(POLL, 200, approved(&csr, &wrong));
        assert_eq!(e.guide.poll_enrollment().await.unwrap_err().code(), "TLS");
        assert!(installed(&e).is_none());
    }
    // Nothing was given up: the right chain completes the same enrollment. The root is not the one
    // of the edge's own certificate, and need not be sent.
    let issuing_only = old.cert_pem.clone();
    e.on(POLL, 200, approved(&csr, &issuing_only));
    assert_eq!(e.guide.poll_enrollment().await.unwrap(), EnrollmentState::Approved);

    let before = installed(&e);
    let (key, csr) = tls::generate_tls_key_and_csr("x").unwrap();
    e.guide.store.put(ITEM_TLS_KEY_NEXT, &key).unwrap();
    e.guide.store.put(ITEM_TLS_CSR_NEXT, csr.as_bytes()).unwrap();
    const RECOVER: &str = "POST /devices/certificate/recover";
    e.on(RECOVER, 200, approved(&csr, &new.chain_pem));
    assert_eq!(e.guide.recover_renewal().await.unwrap_err().code(), "TLS");
    assert!(installed(&e) == before && e.guide.renewal_pending().unwrap());
    e.on(RECOVER, 200, approved(&csr, &old.chain_pem));
    e.guide.recover_renewal().await.unwrap();
    assert!(installed(&e) != before && !e.guide.renewal_pending().unwrap());
}

/// While the sender's name is being looked up, the user confirms other devices elsewhere in the app.
#[tokio::test]
async fn an_approval_keeps_the_confirmations_made_meanwhile() {
    let e = Edge::new().await;
    let h = e.f.env.body.header.clone();
    let path = e.guide.profile.trust_path();
    let yes = [(h.sender_device_id, key("sender").fingerprint())];
    let carol = listed(Uuid::new_v4(), Uuid::new_v4(), &DeviceKeys::generate());
    // The same device with the key that has replaced the one in the file.
    let newer = DirectoryEntry {
        key_version: 2,
        ..listed(h.sender_user_id, h.sender_device_id, &DeviceKeys::generate())
    };
    for meanwhile in [carol, newer] {
        let _ = std::fs::remove_file(&path);
        let (p, m) = (path.clone(), meanwhile.clone());
        e.react(move |line, _| {
            if line == "GET /directory" {
                let mut store = TrustStore::load(&p).unwrap();
                store.confirm(&m);
                store.save(&p).unwrap();
            }
            None
        });
        let (_, trust) = e.guide.check_sender(&h, &yes).await.unwrap();
        assert_eq!(trust, SenderTrust::Known);
        let store = TrustStore::load(&path).unwrap();
        assert_eq!(store.status(&meanwhile), TrustStatus::Known);
        assert!(store.devices.contains_key(&h.sender_device_id));
    }
}

/// Two confirmations at the same moment, each reading the file before either writes it.
#[test]
fn confirmations_from_two_threads_are_both_kept() {
    let path = crate::tests::tdir("trust").join("trust.json");
    let both = TrustDecision {
        accept_new: true,
        accept_changed: true,
    };
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..10 {
                    let e = listed(Uuid::new_v4(), Uuid::new_v4(), &DeviceKeys::generate());
                    TrustStore::confirm_in(&path, &[&e], both).unwrap();
                }
            });
        }
    });
    assert_eq!(TrustStore::load(&path).unwrap().devices.len(), 80);
}

/// As the edge describes a direct chat between us and `other`.
fn direct_view(e: &Edge, conv: Uuid, other: &DirectoryEntry) -> ConversationView {
    let member = |d: &DirectoryEntry| MemberView {
        user_id: d.user_id,
        display_name: d.display_name.clone(),
        role: MemberRole::Member,
    };
    ConversationView {
        conversation_id: conv,
        kind: ConversationKind::Direct,
        title: None,
        members: vec![member(&e.pair()[0]), member(other)],
        version: 3,
        created_at: "2026-12-01T00:00:00Z".into(),
        last_message_at: None,
        unread: 0,
    }
}

/// A profile of v0.1.1: the chat is known from the message store alone, and by now the edge lists
/// another confirmed person in it.
#[tokio::test]
async fn a_chat_known_from_an_older_version_stays_with_its_person() {
    let e = Edge::new().await;
    let g = &e.guide;
    let conv = e.chat();
    let [me, peer] = e.pair();
    let carol = listed(Uuid::new_v4(), Uuid::new_v4(), &DeviceKeys::generate());
    let mut trust = TrustStore::load(&g.profile.trust_path()).unwrap();
    trust.confirm(&carol);
    trust.save(&g.profile.trust_path()).unwrap();
    std::fs::remove_file(g.profile.peers_path()).unwrap();
    let cached = LocalRecord::Conversation(direct_view(&e, conv, &peer));
    g.local_store().unwrap().append(&[cached]).unwrap();
    e.on(
        &format!("GET /conversations/{conv}"),
        200,
        json!(direct_view(&e, conv, &carol)),
    );
    e.lists(conv, conv, &[me, carol]);

    let src = e.f.root.join("src.bin");
    let codes = async || {
        [
            g.conversation_trust(conv).await.unwrap_err().code(),
            g.send_message(conv, "selam", None, vec![], &[])
                .await
                .unwrap_err()
                .code(),
            g.share_file_in_conversation(conv, &src, "", &[])
                .await
                .unwrap_err()
                .code(),
        ]
    };
    assert_eq!(codes().await, ["FOREIGN_DEVICE"; 3]);

    // Whom the chat belonged to cannot be read: that is no first sight either.
    let _ = std::fs::remove_file(g.profile.peers_path());
    let store = g.profile.local_store_path();
    let good = std::fs::read(&store).unwrap();
    std::fs::write(&store, [b"bozuk\n", &good[..]].concat()).unwrap();
    assert_eq!(codes().await, ["LOCAL_STORE"; 3]);
    assert!(
        !e.asked("POST /conversations") && !e.asked("POST /transfers"),
        "{:?}",
        e.seen
    );

    // Nothing is known here: the chat is taken as it is first seen.
    std::fs::remove_file(&store).unwrap();
    assert!(g.conversation_trust(conv).await.unwrap().is_empty());
    let _ = g.send_message(conv, "selam", None, vec![], &[]).await;
    assert!(e.asked("POST /conversations"));
}

/// The list replaces what this device remembers only once the people in it are on record.
#[tokio::test]
async fn the_list_of_chats_does_not_erase_who_was_known() {
    let e = Edge::new().await;
    let g = &e.guide;
    let conv = Uuid::new_v4();
    let carol = listed(Uuid::new_v4(), Uuid::new_v4(), &DeviceKeys::generate());
    let first = direct_view(&e, conv, &e.pair()[1]);
    g.local_store()
        .unwrap()
        .append(&[LocalRecord::Conversation(first.clone())])
        .unwrap();
    e.on("GET /conversations", 200, json!([direct_view(&e, conv, &carol)]));
    std::fs::write(g.profile.peers_path(), b"bozuk").unwrap();
    assert_eq!(g.conversations().await.unwrap().len(), 1);
    assert_eq!(g.local_state().unwrap().conversations[&conv].members, first.members);
    std::fs::remove_file(g.profile.peers_path()).unwrap();
    g.conversations().await.unwrap();
    assert!(
        !Peers::load(&g.profile.peers_path())
            .unwrap()
            .chosen(conv, carol.user_id)
    );
}

/// A first try with a spent code gives up the old keys, not the history or whose it is.
#[tokio::test]
async fn the_history_stays_with_its_user_through_every_enrollment() {
    let mut e = Edge::new().await;
    e.guide.config.username = Some("bob".into());
    e.guide.profile.save_config(&e.guide.config).unwrap();
    let sent = || TransferMeta::new(Uuid::new_v4(), LocalDirection::Out, "a".into(), now_rfc3339());
    e.guide.record_transfer(sent()).unwrap();
    let keys = |e: &Edge| e.guide.store.get(ITEM_DEVICE_KEYS).unwrap().map(|k| k.to_vec());
    let before = keys(&e);
    let r = e.guide.reenroll("K", "mehmet", "p", "pc").await;
    assert_eq!(r.unwrap_err().code(), "OTHER_USER");
    assert!(before.is_some() && keys(&e) == before);

    const ASK: &str = "POST /devices/challenge";
    let asked = |e: &Edge| e.seen.lock().unwrap().iter().filter(|l| l.starts_with(ASK)).count();
    assert_eq!(
        e.guide.reenroll("K", "bob", "p", "pc").await.unwrap_err().code(),
        "not_found"
    );
    let n = asked(&e);
    assert!(n > 0 && keys(&e) != before);
    // As after a restart of the program.
    e.guide.config = e.guide.profile.load_config().unwrap();
    assert_eq!(
        e.guide.enroll_csr("K2", "mehmet", "p", "pc").await.unwrap_err().code(),
        "OTHER_USER"
    );
    std::fs::copy(e.f.root.join("ca.pem"), e.guide.profile.cert_path()).unwrap();
    assert_eq!(
        e.guide.enroll("K2", "mehmet", "p", "pc").await.unwrap_err().code(),
        "OTHER_USER"
    );
    assert_eq!(asked(&e), n);
    // The same person tries again with a new code; another one after the history is erased.
    assert_eq!(
        e.guide.enroll_csr("K2", " Bob", "p", "pc").await.unwrap_err().code(),
        "not_found"
    );
    e.guide.wipe_local_messages(false).await.unwrap();
    assert_eq!(
        e.guide.enroll_csr("K2", "mehmet", "p", "pc").await.unwrap_err().code(),
        "not_found"
    );
}

/// The profile does not know a user name (an early version did not keep it), only the user's id.
#[tokio::test]
async fn a_login_as_someone_else_does_not_open_the_history() {
    let mut e = Edge::new().await;
    let old = e.guide.config.user_id;
    let pair = json!({"accessToken": "b", "refreshToken": "N", "accessExpiresAt": "2099-01-01T00:00:00Z", "refreshExpiresAt": "2099-01-01T00:00:00Z"});
    e.on("POST /auth/login", 200, pair);
    e.on("POST /auth/logout", 204, json!(null));
    let other = Uuid::new_v4();
    let me = json!({"userId": other, "username": "mehmet", "displayName": "Mehmet", "roles": [], "deviceId": e.f.rdev});
    e.on("GET /me", 200, me);
    let meta = TransferMeta::new(Uuid::new_v4(), LocalDirection::Out, "a".into(), now_rfc3339());
    e.guide.record_transfer(meta).unwrap();
    let r = e.guide.login("mehmet", "p").await;
    assert_eq!(r.unwrap_err().code(), "OTHER_USER");
    assert!(e.asked("POST /auth/logout"));
    assert!(e.guide.store.get(ITEM_REFRESH).unwrap().is_none());
    let kept = e.guide.profile.load_config().unwrap();
    assert_eq!((kept.user_id, kept.username, e.guide.config.user_id), (old, None, old));
    // Nothing is left to protect.
    e.guide.wipe_local_messages(false).await.unwrap();
    e.guide.login("mehmet", "p").await.unwrap();
    assert_eq!(e.guide.config.user_id, Some(other));
}

/// The message of a file share, sealed for both devices of the chat.
fn share_message(e: &Edge, conv: Uuid, ids: &[Uuid]) -> SealedMessage {
    let [me, _] = e.pair();
    let to = e.pair().map(|d| guide_crypto::message::RecipientKey {
        device_id: d.device_id,
        key_version: 1,
        wrap_public_key: d.wrap_public_key,
    });
    let header = MessageHeader {
        protocol: PROTOCOL_VERSION,
        message_id: Uuid::new_v4(),
        conversation_id: conv,
        conversation_version: 3,
        sender_user_id: me.user_id,
        sender_device_id: me.device_id,
        sender_key_version: 1,
        sent_at: "2026-12-16T10:00:00Z".into(),
    };
    let plain = MessagePlain {
        text: "ektedir".into(),
        reply_to: None,
        transfer_ids: ids.to_vec(),
    };
    guide_crypto::message::seal_message(header, &plain, &to, &key("recipient")).unwrap()
}

fn view_of(m: &SealedMessage) -> MessageView {
    let h = &m.body.header;
    MessageView {
        message_id: h.message_id,
        conversation_id: h.conversation_id,
        sender_user_id: h.sender_user_id,
        sender_device_id: h.sender_device_id,
        received_at: "2026-12-16T10:00:01Z".into(),
        expires_at: "2099-01-01T00:00:00Z".into(),
        sealed: m.clone(),
        delivered_devices: 0,
        recipient_devices: 2,
    }
}

impl Edge {
    /// What the edge says about our messages in `conv`.
    fn receipts(&self, conv: Uuid, listed: &[Uuid]) {
        let row = |id: &Uuid| json!({"messageId": id, "deliveredDevices": 0, "recipientDevices": 2, "readUsers": 0, "recipientUsers": 1});
        let rows: Vec<Value> = listed.iter().map(row).collect();
        let r = json!({"conversationId": conv, "readsVisible": false, "receipts": rows});
        self.on(&format!("GET /conversations/{conv}/receipts"), 200, r);
    }

    fn page(&self, conv: Uuid, messages: &[MessageView]) {
        let p = json!({"messages": messages, "nextCursor": null});
        self.on(&format!("GET /conversations/{conv}/messages"), 200, p);
    }

    /// Left behind by a process that ended while it shared a file.
    fn cut_share(&self, marker: Value) -> PathBuf {
        let path = self
            .guide
            .profile
            .tmp_dir()
            .join(format!("share-{}.json", Uuid::new_v4()));
        std::fs::write(&path, marker.to_string()).unwrap();
        path
    }

    fn cancelled(&self) -> bool {
        self.asked(&format!("POST /transfers/{}/cancel", self.id))
    }
}

const GONE_PID: u32 = 99_999_999;

/// The process ended between the edge's answer and the local store.
#[tokio::test]
async fn a_share_whose_message_arrived_keeps_its_files() {
    let e = Edge::new().await;
    let conv = e.chat();
    let m = share_message(&e, conv, &[e.id]);
    let id = m.body.header.message_id;
    e.receipts(conv, &[id]);
    // Read by everyone already: the edge has only the receipt left.
    e.page(conv, &[]);
    let marker = e.cut_share(json!({"pid": GONE_PID, "ids": [e.id], "conversation": conv, "message": m}));
    e.guide.resume().await;
    assert!(!e.cancelled() && !marker.exists());
    let st = e.guide.local_state().unwrap();
    assert_eq!(
        (st.messages[&id].text.as_str(), st.messages[&id].outgoing),
        ("ektedir", true)
    );
    assert_eq!(st.messages[&id].transfer_ids, [e.id]);
}

#[tokio::test]
async fn a_share_is_undone_only_when_the_edge_does_not_have_its_message() {
    let e = Edge::new().await;
    let conv = e.chat();
    let m = share_message(&e, conv, &[e.id]);
    let marker = e.cut_share(json!({"pid": GONE_PID, "ids": [e.id], "conversation": conv, "message": m}));
    // No answer, and a list that ends before it gets back to that time.
    let others: Vec<Uuid> = (0..200).map(|_| Uuid::new_v4()).collect();
    e.guide.resume().await;
    e.receipts(conv, &others);
    e.guide.resume().await;
    assert!(!e.cancelled() && marker.exists());
    e.receipts(conv, &others[..3]);
    e.guide.resume().await;
    assert!(e.cancelled() && !marker.exists());
}

#[tokio::test]
async fn a_share_cut_short_before_its_message_is_undone_without_asking() {
    let e = Edge::new().await;
    let conv = e.chat();
    let marker = e.cut_share(json!({"pid": GONE_PID, "ids": [e.id], "conversation": conv}));
    e.guide.resume().await;
    assert!(e.cancelled() && !marker.exists());
}

/// v0.1.1 wrote the transfers alone.
#[tokio::test]
async fn an_older_marker_is_settled_from_the_chat() {
    let e = Edge::new().await;
    let conv = e.chat();
    let marker = e.cut_share(json!({"pid": GONE_PID, "ids": [e.id]}));
    let meta = TransferMeta {
        conversation_id: Some(conv),
        ..TransferMeta::new(e.id, LocalDirection::Out, "a.txt".into(), now_rfc3339())
    };
    e.guide.record_transfer(meta).unwrap();
    e.guide.resume().await;
    assert!(!e.cancelled() && marker.exists(), "the edge said nothing");
    // A message of ours that this device does not know: it may be the one.
    let m = share_message(&e, conv, &[e.id]);
    e.receipts(conv, &[m.body.header.message_id]);
    e.page(conv, &[]);
    e.guide.resume().await;
    assert!(!e.cancelled() && marker.exists());
    e.page(conv, &[view_of(&m)]);
    e.guide.resume().await;
    assert!(!e.cancelled() && !marker.exists());
    // Another share: every message of ours is known here and none names its file.
    let unsent = TransferView {
        transfer_id: Uuid::new_v4(),
        ..e.view()
    };
    let id = unsent.transfer_id;
    e.on(&format!("GET /transfers/{id}"), 200, json!(unsent));
    let meta = TransferMeta {
        conversation_id: Some(conv),
        ..TransferMeta::new(id, LocalDirection::Out, "b.txt".into(), now_rfc3339())
    };
    e.guide.record_transfer(meta).unwrap();
    let marker = e.cut_share(json!({"pid": GONE_PID, "ids": [id]}));
    e.guide.resume().await;
    assert!(e.asked(&format!("POST /transfers/{id}/cancel")) && !marker.exists());
}

/// The edge stores the message and the connection breaks before the answer.
#[tokio::test]
async fn a_lost_answer_to_the_message_does_not_undo_the_share() {
    for stored in [true, false] {
        let mut e = Edge::new().await;
        Arc::get_mut(&mut e.guide.api).unwrap().try_once();
        let conv = e.chat();
        let h = e.f.env.body.header.clone();
        let made = TransferView {
            sender_user_id: h.recipient_user_id,
            sender_device_id: h.recipient_device_id,
            recipient_user_id: h.sender_user_id,
            recipient_device_id: h.sender_device_id,
            ..e.view()
        };
        e.on(&format!("GET /transfers/{}", e.id), 200, json!(made));
        e.page(conv, &[]);
        let kept: Arc<Shared<Option<Uuid>>> = Default::default();
        e.react(move |line, body| {
            if line == "POST /transfers" {
                return Some(answer(201, json!(made)).into_bytes());
            }
            if line == format!("POST /conversations/{conv}/messages") {
                let m: SealedMessage = serde_json::from_str(body).unwrap();
                *kept.lock().unwrap() = stored.then_some(m.body.header.message_id);
                return Some(vec![]);
            }
            if line == format!("GET /conversations/{conv}/receipts") {
                let rows: Vec<Value> = kept.lock().unwrap().iter()
                    .map(|id| json!({"messageId": id, "deliveredDevices": 0, "recipientDevices": 2, "readUsers": 0, "recipientUsers": 1}))
                    .collect();
                let r = json!({"conversationId": conv, "readsVisible": false, "receipts": rows});
                return Some(answer(200, r).into_bytes());
            }
            None
        });
        let src = e.f.root.join("src.bin");
        let r = e.guide.share_file_in_conversation(conv, &src, "", &[]).await;
        assert!(!e.cancelled(), "{:?}", e.seen);
        let markers = || {
            names_in(&e.guide.profile.tmp_dir())
                .iter()
                .filter(|n| n.starts_with("share-"))
                .count()
        };
        if stored {
            let shared = r.unwrap().message;
            assert_eq!(shared.transfer_ids, [e.id]);
            assert!(e.guide.local_state().unwrap().messages.contains_key(&shared.message_id));
            assert_eq!(markers(), 0);
        } else {
            // It could still be under way. Settled at the next connection.
            assert_eq!(r.unwrap_err().code(), "NETWORK");
            assert_eq!(markers(), 1);
            e.guide.resume().await;
            assert!(e.cancelled() && markers() == 0);
        }
    }
}
