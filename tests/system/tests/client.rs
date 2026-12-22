//! guide-client against a real `guide-edge` process: concurrent receive, resume and watch.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use guide_client::p2p::P2pConfig;
use guide_client::{Guide, Progress, TrustDecision};
use guide_contracts::Route;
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

    async fn bob_online(&self) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while self.admin.dashboard().await.unwrap()["onlineDevices"] != 1 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .expect("bob çevrimiçi olmadı");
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
        w.bob_online().await;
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

async fn scenario(root: &Path) {
    let mut edge = Edge::new(root).unwrap();
    edge.setup().unwrap();
    edge.start().await.unwrap();
    let admin = Admin::login(&edge).await.unwrap();
    let clients = member::clients_root(root);
    let mut steps = vec![];
    member::create(&mut edge, &admin, &clients, "alice", &mut steps)
        .await
        .unwrap();
    member::create(&mut edge, &admin, &clients, "carol", &mut steps)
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
        admin,
    };
    std::fs::create_dir_all(&w.files).unwrap();

    resume_during_a_download(&w).await;
    closed_transfer_leaves_nothing_behind(&w).await;
    queued_transfer_during_a_direct_receive(&w).await;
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
