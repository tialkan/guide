//! guide-client against a real `guide-edge` process: concurrent receive, resume and watch.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use guide_client::journal::Stage;
use guide_client::localstore::{ReceiptCheck, SenderTrust};
use guide_client::p2p::P2pConfig;
use guide_client::profile::{TrustStore, TrustedDevice};
use guide_client::{ClientError, Guide, Profile, Progress, TrustDecision};
use guide_contracts::{EnrollmentState, Route, TransferState};
use guide_system::admin::Admin;
use guide_system::edge::Edge;
use guide_system::util::{list_files, sha256_file, write_synthetic};
use guide_system::{disk::DiskImage, member};
use uuid::Uuid;

const TRUST_NEW: TrustDecision = TrustDecision {
    accept_new: true,
    accept_changed: false,
};

type Seen = Arc<Mutex<Vec<Progress>>>;

struct World {
    clients: PathBuf,
    files: PathBuf,
    bob_device: Uuid,
    bob_user: Uuid,
    carol_user: Uuid,
    admin: Admin,
}

impl World {
    async fn guide(&self, name: &str) -> (Guide, Seen) {
        let seen = Seen::default();
        let sink = seen.clone();
        let g = member::open(&self.clients, name, None)
            .await
            .unwrap()
            .with_progress(Arc::new(move |p: &Progress| sink.lock().unwrap().push(p.clone())));
        (g, seen)
    }

    fn source(&self, name: &str, size: u64) -> PathBuf {
        let p = self.files.join(name);
        write_synthetic(&p, size, size).unwrap();
        p
    }

    fn dest(&self, name: &str) -> PathBuf {
        let p = self.files.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    async fn online(&self, devices: u64) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while self.admin.dashboard().await.unwrap()["onlineDevices"] != devices {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .expect("cihazlar çevrimiçi olmadı");
    }

    async fn send(&self, from: &Guide, src: &Path) -> Uuid {
        let to = from.resolve_recipient(&self.bob_device.to_string()).await.unwrap();
        from.send_file(&to, TRUST_NEW, src).await.unwrap().transfer_id
    }
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(240), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("zaman aşımı: {what}"));
}

fn chunks_of(seen: &Seen, id: Uuid) -> u64 {
    let seen = seen.lock().unwrap();
    seen.iter()
        .filter_map(|p| match p {
            Progress::Downloading { transfer_id, done, .. } if *transfer_id == id => Some(*done),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

/// Login starts `resume` and `watch` together, and `watch` resumes again on every reconnect: a
/// running download must survive that and end as one file.
async fn resume_during_a_download(w: &World) {
    let (alice, _) = w.guide("alice").await;
    let (bob, seen) = w.guide("bob").await;
    let src = w.source("rapor.bin", 12_000_000);
    let dest = w.dest("suren-indirme");
    let id = w.send(&alice, &src).await;
    let (received, resumed) = tokio::join!(bob.receive(id, &dest), async {
        until("indirme başlasın", || chunks_of(&seen, id) >= 1).await;
        bob.resume().await
    });
    assert!(received.unwrap().receipt_sent);
    for (id, r) in resumed {
        r.unwrap_or_else(|e| panic!("{id}: {e}"));
    }
    let files = list_files(&dest);
    assert_eq!(files, [PathBuf::from("rapor.bin")]);
    assert_eq!(sha256_file(&dest.join("rapor.bin")), sha256_file(&src));
}

/// The sender cancels while the recipient is offline in the middle of a download.
async fn closed_transfer_leaves_nothing_behind(w: &World) {
    let (alice, _) = w.guide("alice").await;
    let (bob, seen) = w.guide("bob").await;
    let dest = w.dest("iptal");
    let id = w.send(&alice, &w.source("iptal.bin", 12_000_000)).await;
    tokio::select! {
        r = bob.receive(id, &dest) => panic!("yarıda kesilmeliydi: {r:?}"),
        _ = until("indirme başlasın", || chunks_of(&seen, id) >= 2) => {}
    }
    let sidecar = bob.profile.tmp_dir().join(format!("recv-{id}"));
    assert!(sidecar.exists());
    alice.cancel(id).await.unwrap();
    let resumed = bob.resume().await;
    assert!(resumed.iter().any(|(i, r)| *i == id && r.is_err()));
    assert!(!sidecar.exists());
    assert_eq!(list_files(&dest), Vec::<PathBuf>::new());
    assert!(bob.resume().await.is_empty(), "kapanan aktarım yeniden denenmez");
}

/// A transfer queued while a direct receive runs waits for its turn; messages do not.
async fn queued_transfer_during_a_direct_receive(w: &World) {
    let loopback = P2pConfig {
        allow_loopback: true,
        ..Default::default()
    };
    let (alice, _) = w.guide("alice").await;
    let alice = alice.with_p2p(loopback.clone());
    let (carol, _) = w.guide("carol").await;
    let (bob, seen) = w.guide("bob").await;
    let bob = bob.with_p2p(loopback);
    let dest = w.dest("otomatik");
    let direct = w.source("dogrudan.bin", 80_000_000);
    let queued = w.source("kuyruk.bin", 300_000);
    let conv = carol.create_direct(w.bob_user).await.unwrap().conversation_id;
    let approvals: Vec<_> = carol
        .conversation_trust(conv)
        .await
        .unwrap()
        .into_iter()
        .map(|p| (p.entry.device_id, p.entry.fingerprint))
        .collect();

    let scenario = async {
        w.online(1).await;
        let to = alice.resolve_recipient(&w.bob_device.to_string()).await.unwrap();
        let h = alice.begin_send(&to, TRUST_NEW, &direct, None).await.unwrap();
        let id = h.transfer.transfer_id;
        let send = alice.finish_send(h);
        let others = async {
            until("doğrudan alım başlasın", || chunks_of(&seen, id) >= 1).await;
            w.send(&carol, &queued).await;
            carol
                .send_message(conv, "sırada", None, vec![], &approvals)
                .await
                .unwrap();
            until("ileti", || {
                let seen = seen.lock().unwrap();
                seen.iter()
                    .any(|p| matches!(p, Progress::MessagesSynced { new, .. } if !new.is_empty()))
            })
            .await;
        };
        let (sent, ()) = tokio::join!(send, others);
        assert_eq!(sent.unwrap().route, Route::P2p);
        until("iki dosya", || {
            ["dogrudan.bin", "kuyruk.bin"].iter().all(|f| dest.join(f).exists())
        })
        .await;
        assert_eq!(sha256_file(&dest.join("dogrudan.bin")), sha256_file(&direct));
        assert_eq!(sha256_file(&dest.join("kuyruk.bin")), sha256_file(&queued));
    };
    tokio::select! {
        r = bob.watch(Some(&dest)) => panic!("izleme bitti: {r:?}"),
        _ = scenario => {}
    }

    // Opening a chat syncs it, and a UI opens the chat again on `MessagesSynced`: without
    // anything new there must be no event.
    bob.sync_conversation(conv).await.unwrap();
    bob.mark_read(conv).unwrap();
    seen.lock().unwrap().clear();
    let store = bob.profile.local_store_path();
    let before = std::fs::metadata(&store).unwrap().len();
    bob.sync_conversation(conv).await.unwrap();
    bob.mark_read(conv).unwrap();
    assert!(seen.lock().unwrap().is_empty(), "{seen:?}");
    assert_eq!(std::fs::metadata(&store).unwrap().len(), before);
}

/// A file goes through the same trust store as a message: a first-seen sender passes and is marked,
/// a changed key stops the receive until exactly the new fingerprint is approved.
async fn a_changed_sender_key_stops_the_receive(w: &World) {
    let (alice, _) = w.guide("alice").await;
    let (bob, _) = w.guide("bob").await;
    let trust = bob.profile.trust_path();
    let _ = std::fs::remove_file(&trust);
    let src = w.source("anahtar.bin", 300_000);
    let first = bob
        .receive(w.send(&alice, &src).await, &w.dest("ilk-gorulen"))
        .await
        .unwrap();
    assert_eq!(first.sender_trust, Some(SenderTrust::New));
    assert!(!trust.exists(), "ilk görülen anahtar kendiliğinden onaylanmaz");

    let device = alice.config.device_id.unwrap();
    let mut store = TrustStore::default();
    store.devices.insert(
        device,
        TrustedDevice {
            user_id: alice.config.user_id.unwrap(),
            key_version: 1,
            fingerprint: "ab".repeat(32),
            confirmed_at: "2026-12-01T00:00:00Z".into(),
            name: None,
        },
    );
    store.save(&trust).unwrap();
    let id = w.send(&alice, &src).await;
    let dest = w.dest("degisen-anahtar");
    let current = alice.device_fingerprint().unwrap();
    for wrong in [
        vec![],
        vec![(device, "cd".repeat(32))],
        vec![(w.bob_device, current.clone())],
    ] {
        let r = bob.receive_approved(id, &dest, &wrong).await;
        let Err(ClientError::SenderKeyChanged(p)) = r else {
            panic!("durmalıydı: {r:?}")
        };
        assert_eq!(p.stored, Some("ab".repeat(32)));
        assert_eq!((p.entry.device_id, &p.entry.fingerprint), (device, &current));
        assert_eq!(list_files(&dest), Vec::<PathBuf>::new());
        assert!(!bob.profile.tmp_dir().join(format!("recv-{id}")).exists());
        assert!(bob.journal().unwrap().get(id).is_none());
        assert_eq!(bob.status(id).await.unwrap().state, TransferState::Queued);
    }
    let r = bob
        .receive_approved(id, &dest, &[(device, current.clone())])
        .await
        .unwrap();
    assert!(r.receipt_sent);
    assert_eq!(sha256_file(&r.path), sha256_file(&src));
    assert_eq!(TrustStore::load(&trust).unwrap().devices[&device].fingerprint, current);
    let next = bob.receive(w.send(&alice, &src).await, &dest).await.unwrap();
    assert_eq!(next.sender_trust, Some(SenderTrust::Known));
}

/// The process dies between saving the file and sending the receipt; the user moves the file.
async fn a_moved_file_still_gets_its_receipt(w: &World) {
    let (alice, _) = w.guide("alice").await;
    let id = w.send(&alice, &w.source("tasinan.bin", 300_000)).await;
    let dest = w.dest("tasinan");
    let bob = member::open(&w.clients, "bob", None)
        .await
        .unwrap()
        .with_progress(Arc::new(|p: &Progress| {
            assert!(!matches!(p, Progress::Published { .. }), "benzetilen çökme");
        }));
    let target = dest.clone();
    let crashed = tokio::spawn(async move { bob.receive(id, &target).await }).await;
    assert!(crashed.is_err());
    std::fs::rename(dest.join("tasinan.bin"), w.files.join("baska-yer.bin")).unwrap();

    let (bob, _) = w.guide("bob").await;
    assert_eq!(bob.journal().unwrap().get(id).unwrap().stage, Stage::Published);
    for (i, r) in bob.resume().await {
        r.unwrap_or_else(|e| panic!("{i}: {e}"));
    }
    assert_eq!(alice.status(id).await.unwrap().state, TransferState::Delivered);
    assert_eq!(list_files(&dest), Vec::<PathBuf>::new(), "ikinci kopya yazılmaz");
}

fn started(seen: &Seen) -> Vec<Uuid> {
    let seen = seen.lock().unwrap();
    seen.iter()
        .filter_map(|p| match p {
            Progress::SendStarted { transfer_id, .. } => Some(*transfer_id),
            _ => None,
        })
        .collect()
}

/// A group of alice, bob and carol, with every device already confirmed by alice.
async fn group(w: &World, alice: &Guide) -> (Uuid, Vec<(Uuid, String)>) {
    let v = alice
        .create_group("paylaşım", vec![w.bob_user, w.carol_user])
        .await
        .unwrap();
    let pending = alice.conversation_trust(v.conversation_id).await.unwrap();
    let approvals = pending.into_iter().map(|p| (p.entry.device_id, p.entry.fingerprint));
    (v.conversation_id, approvals.collect())
}

async fn no_open_sends(alice: &Guide, ids: &[Uuid]) {
    for id in ids {
        assert_eq!(alice.status(*id).await.unwrap().state, TransferState::Cancelled);
        assert!(!alice.profile.send_spool(*id).exists());
    }
}

async fn a_share_reports_the_device_it_missed(w: &World) {
    let (alice, seen) = w.guide("alice").await;
    let (other, _) = w.guide("alice").await;
    let (conv, approvals) = group(w, &alice).await;
    let src = w.source("grup.bin", 12_000_000);
    let (shared, lost) = tokio::join!(alice.share_file_in_conversation(conv, &src, "", &approvals), async {
        until("iki gönderim", || started(&seen).len() == 2).await;
        other.cancel(started(&seen)[1]).await.unwrap()
    });
    let shared = shared.unwrap();
    let missed: Vec<_> = shared.missed.iter().map(|d| d.device_id).collect();
    assert_eq!(missed, [lost.recipient_device_id]);
    let ids = started(&seen);
    assert_eq!(shared.message.transfer_ids, [ids[0]]);
    assert_eq!(alice.status(ids[0]).await.unwrap().state, TransferState::Queued);
    no_open_sends(&alice, &ids[1..]).await;
}

async fn a_share_that_reaches_nobody_leaves_nothing_open(w: &World) {
    let (alice, seen) = w.guide("alice").await;
    let (other, _) = w.guide("alice").await;
    let (conv, approvals) = group(w, &alice).await;
    let src = w.source("kimse.bin", 12_000_000);
    let (shared, ()) = tokio::join!(alice.share_file_in_conversation(conv, &src, "", &approvals), async {
        until("iki gönderim", || started(&seen).len() == 2).await;
        for id in started(&seen) {
            other.cancel(id).await.unwrap();
        }
    });
    assert!(shared.is_err());
    no_open_sends(&alice, &started(&seen)).await;
    alice.sync_conversation(conv).await.unwrap();
    assert!(alice.conversation_messages(conv).unwrap().is_empty());
}

/// The app quits (here: the task is dropped) when the first copy is already queued.
async fn a_share_cut_short_by_quitting_is_closed_on_resume(w: &World) {
    let (alice, seen) = w.guide("alice").await;
    let (conv, approvals) = group(w, &alice).await;
    let src = w.source("yarim.bin", 12_000_000);
    let queued = || {
        let seen = seen.lock().unwrap();
        seen.iter().any(|p| {
            matches!(
                p,
                Progress::State {
                    state: TransferState::Queued,
                    ..
                }
            )
        })
    };
    tokio::select! {
        r = alice.share_file_in_conversation(conv, &src, "", &approvals) => panic!("yarıda kesilmeliydi: {r:?}"),
        _ = until("ilk kopya", queued) => {}
    }
    let ids = started(&seen);
    assert_eq!(ids.len(), 2);
    let closed = alice.resume().await;
    assert!(ids.iter().all(|id| closed.iter().any(|(i, r)| i == id && r.is_ok())));
    no_open_sends(&alice, &ids).await;
    assert!(alice.resume().await.is_empty());
}

async fn a_share_cut_off_by_the_network_is_closed_later(w: &World, edge: &mut Edge) {
    let (alice, seen) = w.guide("alice").await;
    let (conv, approvals) = group(w, &alice).await;
    let src = w.source("kopan.bin", 12_000_000);
    let (shared, ()) = tokio::join!(alice.share_file_in_conversation(conv, &src, "", &approvals), async {
        until("iki gönderim", || started(&seen).len() == 2).await;
        edge.kill9().unwrap();
    });
    assert!(matches!(shared, Err(ClientError::Network(_))), "{shared:?}");
    edge.start().await.unwrap();
    let ids = started(&seen);
    for id in &ids {
        assert!(!alice.status(*id).await.unwrap().state.is_terminal());
    }
    for (i, r) in alice.resume().await {
        r.unwrap_or_else(|e| panic!("{i}: {e}"));
    }
    no_open_sends(&alice, &ids).await;
}

fn uploaded(seen: &Seen, id: Uuid) -> Vec<u64> {
    let seen = seen.lock().unwrap();
    seen.iter()
        .filter_map(|p| match p {
            Progress::Uploading { transfer_id, done, .. } if *transfer_id == id => Some(*done),
            _ => None,
        })
        .collect()
}

/// The edge restarts in the middle of an upload and stays away for a minute. Nobody signs in again
/// or presses anything: `watch` comes back on both sides, the upload goes on behind the chunks that
/// were stored, and the next message arrives.
async fn a_restart_ends_neither_the_session_nor_the_upload(w: &World, edge: &mut Edge) {
    let (alice, seen) = w.guide("alice").await;
    let (bob, bob_seen) = w.guide("bob").await;
    let src = w.source("uzun.bin", 60_000_000);
    let to = alice.resolve_recipient(&w.bob_device.to_string()).await.unwrap();
    let h = alice.begin_send(&to, TRUST_NEW, &src, None).await.unwrap();
    let id = h.transfer.transfer_id;
    let conv = alice.create_direct(w.bob_user).await.unwrap().conversation_id;
    let script = async {
        w.online(2).await;
        let cut = async {
            until("yükleme başlasın", || {
                uploaded(&seen, id).last().is_some_and(|n| *n >= 3)
            })
            .await;
            // SIGINT: the edge says goodbye with a SHUTDOWN reason.
            edge.stop().unwrap();
        };
        let (sent, ()) = tokio::join!(alice.finish_send(h), cut);
        assert!(matches!(sent, Err(ClientError::Network(_))), "{sent:?}");
        let before = uploaded(&seen, id).len();
        tokio::time::sleep(Duration::from_secs(60)).await;
        edge.start().await.unwrap();
        until("kuyruk", || {
            seen.lock().unwrap().iter().any(|p| {
                matches!(p, Progress::State { transfer_id, state: TransferState::Queued, .. } if *transfer_id == id)
            })
        })
        .await;
        let steps = uploaded(&seen, id);
        assert!(steps[before] > 1, "baştan yüklenmez: {steps:?}");
        assert!(steps.windows(2).all(|s| s[0] <= s[1]), "{steps:?}");
        until("boşaltma", || !alice.profile.send_spool(id).exists()).await;
        bob_seen.lock().unwrap().clear();
        let approvals = [(to.device_id, to.fingerprint.clone())];
        alice
            .send_message(conv, "yeniden", None, vec![], &approvals)
            .await
            .unwrap();
        until("ileti", || {
            let seen = bob_seen.lock().unwrap();
            seen.iter()
                .any(|p| matches!(p, Progress::MessagesSynced { new, .. } if !new.is_empty()))
        })
        .await;
    };
    tokio::select! {
        r = alice.watch(None) => panic!("alice çıktı: {r:?}"),
        r = bob.watch(None) => panic!("bob çıktı: {r:?}"),
        () = script => {}
    }
    let r = bob.receive(id, &w.dest("uzun")).await.unwrap();
    assert_eq!(sha256_file(&r.path), sha256_file(&src));
}

/// The network is gone for longer than a download permit lives: the same call goes on.
async fn a_download_survives_a_lost_permit(w: &World, edge: &mut Edge) {
    let (alice, _) = w.guide("alice").await;
    let (bob, seen) = w.guide("bob").await;
    let src = w.source("kesinti.bin", 60_000_000);
    let id = w.send(&alice, &src).await;
    let dest = w.dest("kesinti");
    let (r, ()) = tokio::join!(bob.receive(id, &dest), async {
        until("indirme başlasın", || chunks_of(&seen, id) >= 2).await;
        edge.kill9().unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        edge.start().await.unwrap();
    });
    assert_eq!(sha256_file(&r.unwrap().path), sha256_file(&src));
    assert_eq!(list_files(&dest), [PathBuf::from("kesinti.bin")]);
}

/// Delivered: the recipient's plain journal no longer names the file, the list still does, and the
/// sender has checked the signature.
async fn a_delivered_file_is_named_only_in_the_encrypted_store(w: &World) {
    let (alice, _) = w.guide("alice").await;
    let (bob, _) = w.guide("bob").await;
    let id = w.send(&alice, &w.source("bordro-ocak.bin", 300_000)).await;
    let r = bob.receive(id, &w.dest("bordro")).await.unwrap();
    let journal = std::fs::read_to_string(bob.profile.journal_path()).unwrap();
    assert!(journal.contains(&id.to_string()) && !journal.contains("bordro"));
    let l = bob.received().unwrap();
    let e = l.iter().find(|e| e.transfer_id == id).unwrap();
    assert_eq!(e.final_path.as_ref(), Some(&r.path));
    // Receiving it again finds the saved file instead of a second copy.
    let again = bob.receive(id, &w.dest("bordro")).await.unwrap();
    assert_eq!(again.path, r.path);
    let sent = alice.status(id).await.unwrap();
    alice.verify_receipts(&[sent]).await;
    assert_eq!(
        alice.local_state().unwrap().transfers[&id].receipt,
        Some(ReceiptCheck::Verified)
    );
}

/// An administrator ends the device: that is not a restart.
async fn a_revoked_device_is_signed_out(w: &World) {
    let (carol, _) = w.guide("carol").await;
    let id = carol.config.device_id.unwrap();
    let revoke = async {
        w.online(1).await;
        w.admin
            .expect(
                reqwest::Method::PATCH,
                &format!("/admin/devices/{id}"),
                Some(serde_json::json!({"action": "revoke"})),
                200,
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    tokio::select! {
        r = carol.watch(None) => assert!(r.unwrap_err().ends_session()),
        () = revoke => panic!("izleme sürüyor"),
    }
}

/// The answer to an enrollment was lost: the same device keys and CSR enroll again with a new code.
async fn a_second_code_enrolls_after_a_lost_answer(w: &World, edge: &Edge) {
    let password = guide_system::util::random_secret();
    let user = w.admin.create_user("dilek", &password).await.unwrap();
    let profile = Profile::open_in(&w.clients, "dilek").unwrap();
    Guide::init(&profile, &edge.url(), &edge.ca_cert()).unwrap();
    let mut g = Guide::open(profile, member::store_for(&w.clients, "dilek").unwrap())
        .await
        .unwrap();
    let first = w.admin.enrollment_code(&user).await.unwrap();
    let lost = g.enroll_csr(&first, "dilek", &password, "mac").await.unwrap();
    let second = w.admin.enrollment_code(&user).await.unwrap();
    let r = g.enroll_csr(&second, "dilek", &password, "mac").await.unwrap();
    assert_ne!(r.device_id, lost.device_id);
    w.admin.approve(&r.device_id).await.unwrap();
    let state = g
        .wait_enrollment(Duration::from_secs(2), Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(state, EnrollmentState::Approved);
    let me = g.login("dilek", &password).await.unwrap();
    assert_eq!(me.device_id.map(|d| d.to_string()), Some(r.device_id));
}

/// The issuing CA of the lab lives 30 days, so a device certificate is due after 20.
async fn login_renews_a_certificate_that_is_due(w: &World, password: &str) {
    use guide_client::keystore::{ITEM_TLS_CSR_NEXT, ITEM_TLS_KEY_NEXT};
    const DAY: i64 = 24 * 3600;
    let fingerprint =
        |g: &Guide| guide_client::tls::cert_fingerprint(&std::fs::read(g.profile.cert_path()).unwrap()).unwrap();
    let (mut alice, _) = w.guide("alice").await;
    let first = fingerprint(&alice);
    alice.login("alice", password).await.unwrap();
    assert_eq!(fingerprint(&alice), first, "yeni sertifika yenilenmez");

    let mut alice = alice.with_clock_offset(21 * DAY);
    alice.login("alice", password).await.unwrap();
    let renewed = fingerprint(&alice);
    assert_ne!(renewed, first);
    let old = alice.api.access_token().await.unwrap();
    alice.api.refresh_now(&old).await.unwrap();
    alice.whoami().await.unwrap();
    // Near the end of the CA the new certificate is due at once, but one renewal a day is enough.
    let mut alice = alice.with_clock_offset(21 * DAY + 3600);
    alice.login("alice", password).await.unwrap();
    assert_eq!(fingerprint(&alice), renewed);

    // The answer to a renewal is lost: the edge has already revoked the certificate in use.
    let store = member::store_for(&w.clients, "alice").unwrap();
    let (key, csr) = guide_client::tls::generate_tls_key_and_csr("guide-device-alice").unwrap();
    store.put(ITEM_TLS_KEY_NEXT, &key).unwrap();
    store.put(ITEM_TLS_CSR_NEXT, csr.as_bytes()).unwrap();
    alice.api.renew_certificate(&csr).await.unwrap();
    let (mut alice, _) = w.guide("alice").await;
    alice.login("alice", password).await.unwrap();
    assert_ne!(fingerprint(&alice), renewed);
    assert!(store.get(ITEM_TLS_KEY_NEXT).unwrap().is_none());
}

async fn scenario(root: &Path) {
    let mut edge = Edge::new(root).unwrap();
    edge.setup().unwrap();
    edge.start().await.unwrap();
    let admin = Admin::login(&edge).await.unwrap();
    let clients = member::clients_root(root);
    let mut steps = vec![];
    let alice = member::create(&mut edge, &admin, &clients, "alice", &mut steps)
        .await
        .unwrap();
    let carol = member::create(&mut edge, &admin, &clients, "carol", &mut steps)
        .await
        .unwrap();
    let bob = member::create(&mut edge, &admin, &clients, "bob", &mut steps)
        .await
        .unwrap();
    let w = World {
        clients,
        files: root.join("files"),
        bob_device: bob.device_id,
        bob_user: bob.user_id.parse().unwrap(),
        carol_user: carol.user_id.parse().unwrap(),
        admin,
    };
    std::fs::create_dir_all(&w.files).unwrap();

    login_renews_a_certificate_that_is_due(&w, &alice.password).await;
    resume_during_a_download(&w).await;
    closed_transfer_leaves_nothing_behind(&w).await;
    queued_transfer_during_a_direct_receive(&w).await;
    a_changed_sender_key_stops_the_receive(&w).await;
    a_moved_file_still_gets_its_receipt(&w).await;
    a_share_reports_the_device_it_missed(&w).await;
    a_share_that_reaches_nobody_leaves_nothing_open(&w).await;
    a_share_cut_short_by_quitting_is_closed_on_resume(&w).await;
    a_second_code_enrolls_after_a_lost_answer(&w, &edge).await;
    a_share_cut_off_by_the_network_is_closed_later(&w, &mut edge).await;
    a_delivered_file_is_named_only_in_the_encrypted_store(&w).await;
    a_download_survives_a_lost_permit(&w, &mut edge).await;
    a_restart_ends_neither_the_session_nor_the_upload(&w, &mut edge).await;
    a_revoked_device_is_signed_out(&w).await;
    edge.stop().unwrap();
}

#[test]
fn client_against_a_real_edge() {
    let disk = DiskImage::create(&format!("client-e2e-{}", std::process::id())).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(scenario(&disk.path().join("run")));
    drop(disk);
}
