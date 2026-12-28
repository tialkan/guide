//! Network-free pipeline tests: sealer → spool → opener → atomic publish, journal.

use std::io::Write;
use std::path::{Path, PathBuf};

use guide_contracts::*;
use guide_crypto::{DeviceKeys, unb64};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::journal::{Journal, JournalEntry, Stage};
use crate::profile::{Profile, TrustDecision, TrustStore};
use crate::recv::{self, ChunkSource};
use crate::{publish, spool};

pub(crate) fn key(name: &str) -> DeviceKeys {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../guide-crypto/tests/vectors/test_keys.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let seed: [u8; 32] = unb64(v[name]["signSeed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    DeviceKeys::from_parts(&seed, &unb64(v[name]["wrapPkcs8"].as_str().unwrap()).unwrap()).unwrap()
}

pub(crate) fn tdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("guide-client-{tag}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn header(size: u64, recipient_device: Uuid) -> Header {
    Header {
        protocol: PROTOCOL_VERSION,
        transfer_id: Uuid::new_v4(),
        sender_user_id: Uuid::new_v4(),
        sender_device_id: Uuid::new_v4(),
        sender_key_version: 1,
        recipient_user_id: Uuid::new_v4(),
        recipient_device_id: recipient_device,
        recipient_key_version: 1,
        size_bytes: size,
        chunk_count: chunk_count(size),
        expires_at: "2099-01-01T00:00:00Z".into(),
        nonce_prefix: guide_crypto::random_nonce_prefix(),
    }
}

/// Deterministic synthetic bytes.
fn data(size: usize) -> Vec<u8> {
    let mut x: u32 = 0x9e37_79b9;
    (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

struct SpoolSource {
    dir: PathBuf,
    corrupt: Option<u64>,
}

impl ChunkSource for SpoolSource {
    fn fetch(&mut self, n: u64) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send {
        let p = spool::chunk_path(&self.dir, n);
        let corrupt = self.corrupt == Some(n);
        async move {
            let mut b = std::fs::read(p)?;
            if corrupt {
                let last = b.len() - 1;
                b[last] ^= 1;
            }
            Ok(b)
        }
    }
}

pub(crate) struct Fixture {
    pub(crate) root: PathBuf,
    pub(crate) spool: PathBuf,
    pub(crate) dest: PathBuf,
    pub(crate) env: Envelope,
    pub(crate) rdev: Uuid,
}

/// Also runs when the test fails, so runs leave nothing in the temp directory.
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub(crate) fn seal_fixture(size: usize, name: &str) -> (Fixture, Vec<u8>) {
    let root = tdir("rt");
    let src = root.join("src.bin");
    let plain = data(size);
    std::fs::write(&src, &plain).unwrap();
    let (s, r) = (key("sender"), key("recipient"));
    let rdev = Uuid::new_v4();
    let h = header(size as u64, rdev);
    let spool_dir = root.join("spool");
    let mut calls = 0;
    let env = spool::seal_to_spool(&src, name, h, &r.wrap_public_b64(), &s, &spool_dir, |_, _| calls += 1).unwrap();
    assert_eq!(calls, chunk_count(size as u64));
    let dest = root.join("dest");
    std::fs::create_dir(&dest).unwrap();
    (
        Fixture {
            root,
            spool: spool_dir,
            dest,
            env,
            rdev,
        },
        plain,
    )
}

async fn receive_local(f: &Fixture, corrupt: Option<u64>) -> Result<PathBuf> {
    let (s, r) = (key("sender"), key("recipient"));
    let mut src = SpoolSource {
        dir: f.spool.clone(),
        corrupt,
    };
    let (tmp, m) =
        recv::open_verify_to_temp(&f.env, &s.sign_public_b64(), &r, f.rdev, &mut src, &f.dest, |_, _| {}).await?;
    let out = publish::publish_no_clobber(&tmp, &f.dest, &m.file_name)?;
    std::fs::remove_file(&tmp)?;
    Ok(out)
}

#[tokio::test]
async fn roundtrip_boundary_sizes() {
    let mib = CHUNK_SIZE as usize;
    for size in [0, 1, mib - 1, mib, mib + 1] {
        let (f, plain) = seal_fixture(size, "örnek rapor.bin");
        // Spool files are private.
        for i in 1..=chunk_count(size as u64) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let m = std::fs::metadata(spool::chunk_path(&f.spool, i)).unwrap();
                assert_eq!(m.permissions().mode() & 0o777, 0o600);
            }
            assert_eq!(
                spool::read_chunk(&f.spool, &f.env, i).unwrap().len() as u64,
                guide_crypto::cipher_len(plain_chunk_len(size as u64, i))
            );
        }
        let out = receive_local(&f, None).await.unwrap();
        assert_eq!(out.file_name().unwrap().to_str().unwrap(), "örnek rapor.bin");
        assert_eq!(std::fs::read(&out).unwrap(), plain, "size {size}");
        // Same name again: no overwrite, "(1)" copy; original intact.
        let out2 = receive_local(&f, None).await.unwrap();
        assert_eq!(out2.file_name().unwrap().to_str().unwrap(), "örnek rapor (1).bin");
        assert_eq!(std::fs::read(&out).unwrap(), plain);
        // No temp leftovers.
        let left: Vec<_> = std::fs::read_dir(&f.dest)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(left.is_empty());
        std::fs::remove_dir_all(&f.root).unwrap();
    }
}

#[tokio::test]
async fn corrupt_chunk_publishes_nothing() {
    let (f, _) = seal_fixture(CHUNK_SIZE as usize + 10, "x.bin");
    let e = receive_local(&f, Some(2)).await.unwrap_err();
    assert!(matches!(e, ClientError::Crypto(_)), "{e:?}");
    assert_eq!(std::fs::read_dir(&f.dest).unwrap().count(), 0, "no file, no temp");
    // Wrong recipient device: rejected before any write.
    let (s, r) = (key("sender"), key("recipient"));
    let mut src = SpoolSource {
        dir: f.spool.clone(),
        corrupt: None,
    };
    assert!(
        recv::open_verify_to_temp(
            &f.env,
            &s.sign_public_b64(),
            &r,
            Uuid::new_v4(),
            &mut src,
            &f.dest,
            |_, _| {}
        )
        .await
        .is_err()
    );
    // Wrong sender key.
    assert!(
        recv::open_verify_to_temp(
            &f.env,
            &key("other").sign_public_b64(),
            &r,
            f.rdev,
            &mut src,
            &f.dest,
            |_, _| {}
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read_dir(&f.dest).unwrap().count(), 0);
    // Local spool corruption is detected before upload.
    let p = spool::chunk_path(&f.spool, 1);
    let mut b = std::fs::read(&p).unwrap();
    b[0] ^= 0xff;
    std::fs::write(&p, b).unwrap();
    assert!(spool::read_chunk(&f.spool, &f.env, 1).is_err());
    std::fs::remove_dir_all(&f.root).unwrap();
}

#[test]
fn one_gb_plus_one_rejected_at_preparation() {
    let d = tdir("big");
    let p = d.join("big.bin");
    let f = std::fs::File::create(&p).unwrap();
    f.set_len(MAX_FILE_BYTES + 1).unwrap(); // sparse, no disk use
    assert!(matches!(spool::check_source(&p), Err(ClientError::TooLarge { size, .. }) if size == MAX_FILE_BYTES + 1));
    f.set_len(MAX_FILE_BYTES).unwrap();
    assert_eq!(spool::check_source(&p).unwrap(), MAX_FILE_BYTES);
    assert!(spool::check_source(&d).is_err(), "directories rejected");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn file_changed_during_preparation_rejected() {
    let d = tdir("chg");
    let src = d.join("a.bin");
    std::fs::write(&src, data(100)).unwrap();
    let h = header(99, Uuid::new_v4());
    let e = spool::seal_to_spool(
        &src,
        "a.bin",
        h,
        &key("recipient").wrap_public_b64(),
        &key("sender"),
        &d.join("s"),
        |_, _| {},
    );
    assert!(e.is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

#[tokio::test]
async fn journal_resume_is_idempotent() {
    let (f, plain) = seal_fixture(5000, "günlük.txt");
    let r = key("recipient");
    let s = key("sender");
    let jpath = f.root.join("journal.json");
    let mut j = Journal::load(&jpath).unwrap();
    let id = f.env.body.header.transfer_id;
    // Crash after verify+link but before the journal recorded Published.
    let mut src = SpoolSource {
        dir: f.spool.clone(),
        corrupt: None,
    };
    let (tmp, m) = recv::open_verify_to_temp(&f.env, &s.sign_public_b64(), &r, f.rdev, &mut src, &f.dest, |_, _| {})
        .await
        .unwrap();
    let mut e = JournalEntry {
        transfer_id: id,
        dest_dir: f.dest.clone(),
        stage: Stage::Verified,
        envelope_hash: f.env.envelope_hash.clone(),
        file_name: Some(m.file_name.clone()),
        temp_path: Some(tmp.clone()),
        final_path: None,
        temp_identity: None,
        size_bytes: 5000,
        file_hash: Some(m.file_hash.clone()),
        receipt: None,
        updated_at: String::new(),
    };
    j.put(e.clone()).unwrap();
    let first = publish::publish_no_clobber(&tmp, &f.dest, &m.file_name).unwrap();
    // Restart: reload journal, detect the existing link instead of publishing again.
    let j2 = Journal::load(&jpath).unwrap();
    let e2 = j2.get(id).unwrap().clone();
    assert_eq!(e2.stage, Stage::Verified);
    let found = publish::find_published(e2.temp_path.as_ref().unwrap(), None, None, &f.dest, &m.file_name).unwrap();
    assert_eq!(found, first);
    std::fs::remove_file(&tmp).unwrap();
    // Published with stored receipt; resume verifies file and reuses identical receipt bytes.
    let rc = recv::make_receipt(&r, &f.env, f.rdev, "2026-12-16T10:00:00Z".into()).unwrap();
    e.stage = Stage::Published;
    e.final_path = Some(found.clone());
    e.receipt = Some(rc.clone());
    let mut j3 = Journal::load(&jpath).unwrap();
    j3.put(e).unwrap();
    let j4 = Journal::load(&jpath).unwrap();
    let e4 = j4.get(id).unwrap();
    assert_eq!(e4.status_text(), "Kaydedildi, teslim onayı alınamadı");
    assert_eq!(e4.receipt.as_ref().unwrap(), &rc);
    recv::verify_file(e4.final_path.as_ref().unwrap(), 5000, e4.file_hash.as_ref().unwrap()).unwrap();
    guide_crypto::verify_receipt(&rc, &r.sign_public_b64(), id, &f.env.envelope_hash, f.rdev).unwrap();
    assert_eq!(j4.pending().len(), 1);
    // Exactly one published copy.
    assert_eq!(std::fs::read_dir(&f.dest).unwrap().count(), 1);
    assert_eq!(std::fs::read(&found).unwrap(), plain);
    // Tampered local copy is detected on resume.
    std::fs::write(&found, b"degisti").unwrap();
    assert!(recv::verify_file(&found, 5000, e4.file_hash.as_ref().unwrap()).is_err());
    std::fs::remove_dir_all(&f.root).unwrap();
}

#[test]
fn tofu_trust_store() {
    let root = tdir("trust");
    let p = Profile::open_in(&root, "alice").unwrap();
    let k = key("recipient");
    let mut e = DirectoryEntry {
        user_id: Uuid::new_v4(),
        display_name: "Bob".into(),
        device_id: Uuid::new_v4(),
        device_name: "bob-mac".into(),
        key_version: 1,
        sign_public_key: k.sign_public_b64(),
        wrap_public_key: k.wrap_public_b64(),
        fingerprint: k.fingerprint(),
    };
    let tp = p.trust_path();
    let mut t = TrustStore::load(&tp).unwrap();
    assert!(matches!(
        t.check(&tp, &e, TrustDecision::default()),
        Err(ClientError::FingerprintUnconfirmed { .. })
    ));
    t.check(
        &tp,
        &e,
        TrustDecision {
            accept_new: true,
            accept_changed: false,
        },
    )
    .unwrap();
    let mut t = TrustStore::load(&tp).unwrap();
    t.check(&tp, &e, TrustDecision::default()).unwrap();
    // Key change: stop, even with accept_new.
    let o = key("other");
    e.sign_public_key = o.sign_public_b64();
    e.wrap_public_key = o.wrap_public_b64();
    e.fingerprint = o.fingerprint();
    assert!(matches!(
        t.check(
            &tp,
            &e,
            TrustDecision {
                accept_new: true,
                accept_changed: false
            }
        ),
        Err(ClientError::FingerprintChanged { .. })
    ));
    t.check(
        &tp,
        &e,
        TrustDecision {
            accept_new: false,
            accept_changed: true,
        },
    )
    .unwrap();
    // Directory fingerprint not matching the keys is rejected outright.
    e.fingerprint = k.fingerprint();
    assert!(
        t.check(
            &tp,
            &e,
            TrustDecision {
                accept_new: true,
                accept_changed: true
            }
        )
        .is_err()
    );
    assert!(Profile::open_in(&root, "../x").is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn keystore_trait_roundtrip() {
    use crate::keystore::{ITEM_DEVICE_KEYS, KeyStore, mem::MemKeyStore};
    let s = MemKeyStore::default();
    let k = key("sender");
    s.put(ITEM_DEVICE_KEYS, &k.to_pkcs8_bundle()).unwrap();
    let back = DeviceKeys::from_pkcs8_bundle(&s.get(ITEM_DEVICE_KEYS).unwrap().unwrap()).unwrap();
    assert_eq!(back.fingerprint(), k.fingerprint());
    s.delete(ITEM_DEVICE_KEYS).unwrap();
    assert!(s.get(ITEM_DEVICE_KEYS).unwrap().is_none());
}

#[allow(dead_code)]
fn _assert_path(_: &Path) {}

/// Fails with a network error once `fail_at` is requested; counts fetches.
struct FlakySource {
    inner: SpoolSource,
    fail_at: Option<u64>,
    fetched: Vec<u64>,
}

impl ChunkSource for FlakySource {
    fn fetch(&mut self, n: u64) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send {
        self.fetched.push(n);
        let fail = self.fail_at == Some(n);
        let f = self.inner.fetch(n);
        async move {
            if fail {
                return Err(ClientError::Network("bağlantı koptu".into()));
            }
            f.await
        }
    }
}

/// Replaying what was already downloaded reads no network, but other tasks (the WebSocket) still
/// get their turn after every chunk.
#[tokio::test(flavor = "current_thread")]
async fn replaying_a_long_prefix_lets_other_tasks_run() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    let n = 5;
    let (f, _) = seal_fixture(CHUNK_SIZE as usize * n, "uzun.bin");
    let side = f.root.join("side");
    std::fs::create_dir(&side).unwrap();
    let sealed: Vec<u8> = (1..=n as u64)
        .flat_map(|i| std::fs::read(spool::chunk_path(&f.spool, i)).unwrap())
        .collect();
    std::fs::write(side.join(recv::SIDECAR_SEALED), sealed).unwrap();
    std::fs::write(side.join(recv::SIDECAR_TAG), &f.env.envelope_hash).unwrap();
    let turns = Arc::new(AtomicU64::new(0));
    let t = turns.clone();
    let other = tokio::spawn(async move {
        loop {
            t.fetch_add(1, SeqCst);
            tokio::task::yield_now().await;
        }
    });
    let mut seen = vec![];
    let mut src = SpoolSource {
        dir: f.spool.clone(),
        corrupt: None,
    };
    let o = recv::open_verify_resumable(
        &f.env,
        &key("sender").sign_public_b64(),
        &key("recipient"),
        f.rdev,
        &mut src,
        &f.dest,
        Some(&side),
        |_, _| seen.push(turns.load(SeqCst)),
    )
    .await
    .unwrap();
    other.abort();
    assert_eq!(o.replayed, n as u64);
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "{seen:?}");
    std::fs::remove_dir_all(&f.root).unwrap();
}

#[tokio::test]
async fn interrupted_download_resumes_without_refetching_verified_chunks() {
    let mib = CHUNK_SIZE as usize;
    let (f, plain) = seal_fixture(4 * mib + 123, "büyük.bin");
    let (s, r) = (key("sender"), key("recipient"));
    let side = f.root.join("recv-side");
    // First attempt dies at chunk 4 (network): chunks 1..=3 are verified and kept sealed.
    let mut src = FlakySource {
        inner: SpoolSource {
            dir: f.spool.clone(),
            corrupt: None,
        },
        fail_at: Some(4),
        fetched: vec![],
    };
    let e = recv::open_verify_resumable(
        &f.env,
        &s.sign_public_b64(),
        &r,
        f.rdev,
        &mut src,
        &f.dest,
        Some(&side),
        |_, _| {},
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(e, ClientError::Network(_)));
    assert!(side.join(recv::SIDECAR_SEALED).exists(), "verified sealed prefix kept");
    let kept = std::fs::metadata(side.join(recv::SIDECAR_SEALED)).unwrap().len();
    assert_eq!(kept, 3 * guide_crypto::cipher_len(CHUNK_SIZE));
    let raw = std::fs::read(side.join(recv::SIDECAR_SEALED)).unwrap();
    assert!(
        !raw.windows(64).any(|w| w == &plain[..64]),
        "sidecar holds ciphertext only"
    );
    // A torn partial write after the prefix is truncated away.
    std::fs::OpenOptions::new()
        .append(true)
        .open(side.join(recv::SIDECAR_SEALED))
        .unwrap()
        .write_all(&[1, 2, 3])
        .unwrap();

    // Second attempt: only chunks 4 and 5 are fetched; output is complete and correct.
    let mut src = FlakySource {
        inner: SpoolSource {
            dir: f.spool.clone(),
            corrupt: None,
        },
        fail_at: None,
        fetched: vec![],
    };
    let o = recv::open_verify_resumable(
        &f.env,
        &s.sign_public_b64(),
        &r,
        f.rdev,
        &mut src,
        &f.dest,
        Some(&side),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(o.replayed, 3);
    assert_eq!(src.fetched, [4, 5]);
    assert_eq!(std::fs::read(&o.temp).unwrap(), plain);

    // Locally damaged sidecar chunk 2: replay stops at 1, chunks 2.. are fetched again (no edge blame).
    let mut bytes = std::fs::read(side.join(recv::SIDECAR_SEALED)).unwrap();
    let at = guide_crypto::cipher_len(CHUNK_SIZE) as usize + 10;
    bytes[at] ^= 1;
    std::fs::write(side.join(recv::SIDECAR_SEALED), &bytes).unwrap();
    let mut src = FlakySource {
        inner: SpoolSource {
            dir: f.spool.clone(),
            corrupt: None,
        },
        fail_at: None,
        fetched: vec![],
    };
    let o = recv::open_verify_resumable(
        &f.env,
        &s.sign_public_b64(),
        &r,
        f.rdev,
        &mut src,
        &f.dest,
        Some(&side),
        |_, _| {},
    )
    .await
    .unwrap();
    assert_eq!(o.replayed, 1);
    assert_eq!(src.fetched, [2, 3, 4, 5]);
    assert_eq!(std::fs::read(&o.temp).unwrap(), plain);

    // Corrupt chunk from the edge: integrity error, sidecar wiped.
    std::fs::remove_dir_all(&side).unwrap();
    let mut src = FlakySource {
        inner: SpoolSource {
            dir: f.spool.clone(),
            corrupt: Some(2),
        },
        fail_at: None,
        fetched: vec![],
    };
    let e = recv::open_verify_resumable(
        &f.env,
        &s.sign_public_b64(),
        &r,
        f.rdev,
        &mut src,
        &f.dest,
        Some(&side),
        |_, _| {},
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(e, ClientError::Crypto(_)));
    assert!(!side.exists());
    std::fs::remove_dir_all(&f.root).unwrap();
}

// ------------------------------------------------------------------ P2P engine

mod p2p_engine {
    use super::*;
    use crate::p2p::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    fn cfg() -> P2pConfig {
        P2pConfig {
            allow_loopback: true,
            ..Default::default()
        }
    }

    fn ev(id: Uuid, role: &str) -> DirectEvidence {
        DirectEvidence {
            transfer_id: id,
            negotiation_id: Uuid::new_v4(),
            role: role.into(),
            ..Default::default()
        }
    }

    /// The caller keeps the port, as the app does: the sender may see its channel open later than
    /// the recipient, and a closed port ends its attempt.
    async fn answer(cfg: P2pConfig, sig: &mut SignalPort, id: Uuid) -> Link {
        let offer = sig.rx.recv().await.unwrap();
        assert_eq!(offer.kind, guide_contracts::events::RTC_OFFER);
        Link::answer(&cfg, sig, offer.data, Instant::now() + cfg.setup, ev(id, "recipient"))
            .await
            .unwrap()
    }

    /// F-27: a loopback pair is local, but outside the organisation policy → CONNECT_FAILED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pair_outside_the_policy_is_connect_failed() {
        let policy = guide_contracts::P2pPolicy {
            allowed_cidrs: vec!["10.99.0.0/16".into()],
            allow_mdns: false,
            version: 1,
        };
        let c = P2pConfig {
            setup: Duration::from_secs(3),
            ..cfg()
        }
        .apply_policy(&policy);
        let (mut a, b) = memory_pair();
        let id = Uuid::new_v4();
        let rc = c.clone();
        let peer = tokio::spawn(async move {
            let mut sig = b;
            if let Some(offer) = sig.rx.recv().await {
                let _ = Link::answer(
                    &rc,
                    &mut sig,
                    offer.data,
                    Instant::now() + rc.setup,
                    ev(id, "recipient"),
                )
                .await;
            }
        });
        let r = Link::offer(&c, &mut a, Instant::now() + c.setup, ev(id, "sender")).await;
        assert!(matches!(r, Err(guide_contracts::RouteReason::ConnectFailed)));
        peer.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn loopback_datachannel_3mib_plus_one() {
        let size = 3 * CHUNK_SIZE as usize + 1;
        let (f, plain) = seal_fixture(size, "p2p.bin");
        let id = f.env.body.header.transfer_id;
        let n = chunk_count(size as u64);
        let (mut a, mut b) = memory_pair();
        let c = cfg();
        let recv_task = {
            let (env, dest, rdev, c) = (f.env.clone(), f.dest.clone(), f.rdev, c.clone());
            tokio::spawn(async move {
                let mut link = answer(c.clone(), &mut b, id).await;
                let (s, r) = (key("sender"), key("recipient"));
                let lost = Arc::new(AtomicBool::new(false));
                let mut src = DirectChunks::new(&mut link, c.stall, id, size as u64, n, lost);
                let (tmp, m) =
                    recv::open_verify_to_temp(&env, &s.sign_public_b64(), &r, rdev, &mut src, &dest, |_, _| {})
                        .await
                        .unwrap();
                src.finish().await.unwrap();
                link.collect_counters().await;
                let out = publish::publish_no_clobber(&tmp, &dest, &m.file_name).unwrap();
                link.close().await;
                (out, link.evidence.clone())
            })
        };
        let mut link = Link::offer(&c, &mut a, Instant::now() + c.setup, ev(id, "sender"))
            .await
            .unwrap();
        let start = await_ready(&mut link, id, Instant::now() + c.setup).await.unwrap();
        assert_eq!(start, 1);
        let lost = AtomicBool::new(false);
        let mut acks = vec![];
        send_stream(
            &mut link,
            &c,
            id,
            start..=n,
            |i| spool::read_chunk(&f.spool, &f.env, i),
            &lost,
            |d, _| acks.push(d),
        )
        .await
        .unwrap();
        assert_eq!(acks, (1..=n).collect::<Vec<_>>());
        link.collect_counters().await;
        let (out, rev) = recv_task.await.unwrap();
        link.close().await;
        assert_eq!(std::fs::read(&out).unwrap(), plain);
        // Selected pair is local on both ends; real channel counters exist.
        for e in [&link.evidence, &rev] {
            assert!(
                ["loopback", "rfc1918", "link-local", "ula"].contains(&e.local_scope.as_str()),
                "{e:?}"
            );
            assert!(
                ["loopback", "rfc1918", "link-local", "ula"].contains(&e.remote_scope.as_str()),
                "{e:?}"
            );
            assert_eq!(e.local_candidate_type, "host");
            assert!(is_local_ip(e.local_ip.parse().unwrap(), true));
        }
        let cipher: u64 = (1..=n).map(|i| sealed_len(size as u64, i) as u64).sum();
        assert!(link.evidence.channel_bytes_sent >= cipher, "{:?}", link.evidence);
        assert!(rev.channel_bytes_received >= cipher, "{rev:?}");
        assert!(link.evidence.ice_bytes_sent >= cipher);
        assert!(link.evidence.min_window >= 1 && link.evidence.min_window <= 4);
        std::fs::remove_dir_all(&f.root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stall_without_acks_is_progress_timeout() {
        let size = 2 * CHUNK_SIZE as usize;
        let (f, _) = seal_fixture(size, "stall.bin");
        let id = f.env.body.header.transfer_id;
        let (mut a, mut b) = memory_pair();
        // Injected short stall limit instead of 15 s.
        let c = P2pConfig {
            stall: Duration::from_millis(400),
            ..cfg()
        };
        let (given_up, waiting) = tokio::sync::oneshot::channel::<()>();
        let silent = tokio::spawn({
            let c = c.clone();
            async move {
                let link = answer(c, &mut b, id).await;
                link.send_frame(&Frame::control(FrameType::Ready, id, 1, 0))
                    .await
                    .unwrap();
                // Read but never acknowledge.
                let _ = waiting.await;
                link.close().await;
            }
        });
        let mut link = Link::offer(&c, &mut a, Instant::now() + c.setup, ev(id, "sender"))
            .await
            .unwrap();
        let start = await_ready(&mut link, id, Instant::now() + c.setup).await.unwrap();
        let t0 = Instant::now();
        let r = send_stream(
            &mut link,
            &c,
            id,
            start..=2,
            |i| spool::read_chunk(&f.spool, &f.env, i),
            &AtomicBool::new(false),
            |_, _| {},
        )
        .await;
        assert_eq!(r, Err(guide_contracts::RouteReason::ProgressTimeout));
        assert!(t0.elapsed() < cfg().stall, "the injected limit counts");
        drop(given_up);
        link.close().await;
        silent.await.unwrap();
        std::fs::remove_dir_all(&f.root).unwrap();
    }

    #[tokio::test]
    async fn no_answer_is_connect_failed_within_setup() {
        let (mut a, _b) = memory_pair();
        let c = P2pConfig {
            setup: Duration::from_millis(500),
            ..cfg()
        };
        let t0 = Instant::now();
        let r = Link::offer(&c, &mut a, Instant::now() + c.setup, ev(Uuid::new_v4(), "sender")).await;
        assert!(matches!(r, Err(guide_contracts::RouteReason::ConnectFailed)));
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn frames_reject_malformed_overlap_and_bounds() {
        let id = Uuid::new_v4();
        let size = CHUNK_SIZE + 10;
        let sealed = vec![7u8; sealed_len(size, 1)];
        let frames = chunk_frames(id, 1, &sealed);
        assert!(frames.iter().all(|f| f.len() <= guide_contracts::MAX_FRAME_BYTES));
        let dec = |b: &bytes::Bytes| Frame::decode(b).unwrap();
        // Truncated, oversize, bad version, bad type, data on a control frame.
        assert_eq!(Frame::decode(&frames[0].slice(..10)), Err(FrameError::Length));
        assert_eq!(
            Frame::decode(&bytes::Bytes::from(vec![1u8; guide_contracts::MAX_FRAME_BYTES + 1])),
            Err(FrameError::Length)
        );
        let mut v = frames[0].to_vec();
        v[0] = 9;
        assert_eq!(Frame::decode(&v.into()), Err(FrameError::Version));
        let mut v = frames[0].to_vec();
        v[1] = 77;
        assert_eq!(Frame::decode(&v.into()), Err(FrameError::Type));
        let mut v = frames[0].to_vec();
        v[1] = FrameType::Ack as u8;
        assert_eq!(Frame::decode(&v.into()), Err(FrameError::Length));

        let mut re = Reassembler::new(id, size, 2, 1);
        assert_eq!(re.push(&dec(&frames[0])), Ok(None));
        // Replay of the same offset = overlap.
        assert_eq!(re.push(&dec(&frames[0])), Err(FrameError::Overlap));
        // Gap (skip a frame).
        assert_eq!(re.push(&dec(&frames[2])), Err(FrameError::Overlap));
        // Wrong total length, wrong transfer, out-of-order chunk.
        let mut f = dec(&frames[1]);
        f.total_len += 1;
        assert_eq!(re.push(&f), Err(FrameError::TotalLen));
        let mut f = dec(&frames[1]);
        f.transfer_id = Uuid::new_v4();
        assert_eq!(re.push(&f), Err(FrameError::Transfer));
        let mut f = dec(&frames[1]);
        f.chunk_index = 2;
        assert_eq!(re.push(&f), Err(FrameError::Order));
        // Past the end of the chunk.
        let mut re2 = Reassembler::new(id, size, 2, 1);
        let mut f = dec(&frames[frames.len() - 1]);
        f.offset = 0;
        f.data = bytes::Bytes::from(vec![0u8; MAX_DATA]);
        f.offset = (sealed.len() - 10) as u32;
        assert_eq!(re2.push(&f), Err(FrameError::Overlap));
        let mut f = dec(&frames[0]);
        f.data = bytes::Bytes::from(vec![0u8; sealed.len() + 1]);
        assert_eq!(re2.push(&f), Err(FrameError::Bounds));
        // Clean sequence reassembles exactly.
        let mut re3 = Reassembler::new(id, size, 2, 1);
        let mut out = None;
        for fr in &frames {
            out = re3.push(&dec(fr)).unwrap();
        }
        assert_eq!(out, Some((1, sealed)));
    }

    #[test]
    fn locality_rules() {
        for (ip, lb, ok) in [
            ("192.168.1.5", false, true),
            ("10.0.0.1", false, true),
            ("172.16.4.4", false, true),
            ("169.254.1.1", false, true),
            ("fd12::1", false, true),
            ("fe80::1", false, true),
            ("::ffff:10.1.2.3", false, true),
            ("127.0.0.1", false, false),
            ("127.0.0.1", true, true),
            ("::1", true, true),
            ("8.8.8.8", true, false),
            ("2001:db8::1", true, false),
            ("::ffff:8.8.8.8", true, false),
        ] {
            assert_eq!(is_local_ip(ip.parse().unwrap(), lb), ok, "{ip}");
        }
        assert_eq!(scope_of("10.1.1.1".parse().unwrap()), "rfc1918");
        assert_eq!(scope_of("8.8.8.8".parse().unwrap()), "public");
    }
}

/// ADR 0005 parity: the client's CSR fingerprint is the edge's, the edge accepts the CSR, and the
/// installed chain (leaf + issuing CA, root dropped) builds a TLS client identity.
#[test]
fn csr_flow_matches_edge_pki() {
    let (key, csr) = crate::tls::generate_tls_key_and_csr("guide-device-t").unwrap();
    assert_eq!(
        crate::tls::csr_fingerprint(&csr).unwrap(),
        guide_pki::csr_fingerprint(&csr).unwrap()
    );
    guide_pki::parse_device_csr(&csr).unwrap();
    let root = guide_pki::Ca::generate_root("GUIDE Test Root").unwrap();
    let issuing = root
        .issue_intermediate("GUIDE Test Issuing", &["guide.test"], 30)
        .unwrap();
    let issued = issuing
        .sign_device_csr(&csr, "7c9e6679-7425-40de-944b-e07fc1f90ae7")
        .unwrap();
    let chain = format!("{}{}", issuing.cert_pem, root.cert_pem);
    let presented = crate::tls::presented_chain(&issued.cert_pem, &chain).unwrap();
    assert_eq!(crate::tls::parse_cert_chain(presented.as_bytes()).unwrap().len(), 2);
    crate::tls::client_config(root.cert_pem.as_bytes(), Some((presented.as_bytes(), &key))).unwrap();
    assert_eq!(
        crate::tls::cert_fingerprint(presented.as_bytes()).unwrap(),
        issued.fingerprint
    );
}

/// Renewal crash window: the certificate on disk pairs with the candidate key → promoted; a
/// candidate that pairs with nothing is left alone; a stale candidate next to a working key goes.
#[test]
fn renewal_candidate_promotion() {
    use crate::keystore::{ITEM_TLS_KEY, ITEM_TLS_KEY_NEXT, KeyStore, mem::MemKeyStore};
    let root = guide_pki::Ca::generate_root("GUIDE Test Root").unwrap();
    let issuing = root
        .issue_intermediate("GUIDE Test Issuing", &["guide.test"], 30)
        .unwrap();
    let chain = format!("{}{}", issuing.cert_pem, root.cert_pem);
    let (old_key, _) = crate::tls::generate_tls_key_and_csr("d").unwrap();
    let (new_key, new_csr) = crate::tls::generate_tls_key_and_csr("d").unwrap();
    let new_cert = issuing
        .sign_device_csr(&new_csr, "7c9e6679-7425-40de-944b-e07fc1f90ae7")
        .unwrap();
    let presented = crate::tls::presented_chain(&new_cert.cert_pem, &chain).unwrap();
    let ca = root.cert_pem.as_bytes();
    assert!(
        crate::tls::client_config(ca, Some((presented.as_bytes(), &old_key))).is_err(),
        "mismatched key refused"
    );

    let store = MemKeyStore::default();
    store.put(ITEM_TLS_KEY, &old_key).unwrap();
    store.put(ITEM_TLS_KEY_NEXT, &new_key).unwrap();
    crate::client::Guide::promote_renewal_candidate(ca, Some(presented.as_bytes()), &store).unwrap();
    assert_eq!(store.get(ITEM_TLS_KEY).unwrap().unwrap().as_slice(), new_key.as_slice());
    assert!(store.get(ITEM_TLS_KEY_NEXT).unwrap().is_none());

    store.put(ITEM_TLS_KEY_NEXT, &old_key).unwrap();
    crate::client::Guide::promote_renewal_candidate(ca, Some(presented.as_bytes()), &store).unwrap();
    assert_eq!(store.get(ITEM_TLS_KEY).unwrap().unwrap().as_slice(), new_key.as_slice());
    assert!(store.get(ITEM_TLS_KEY_NEXT).unwrap().is_none());
}

/// ADR 0008: a candidate with its CSR is a pending renewal (response possibly lost) and survives
/// `open` while the old certificate still pairs; promotion clears both items.
#[test]
fn pending_renewal_candidate_is_kept_for_recovery() {
    use crate::keystore::{ITEM_TLS_CSR_NEXT, ITEM_TLS_KEY, ITEM_TLS_KEY_NEXT, KeyStore, mem::MemKeyStore};
    let root = guide_pki::Ca::generate_root("GUIDE Test Root").unwrap();
    let issuing = root
        .issue_intermediate("GUIDE Test Issuing", &["guide.test"], 30)
        .unwrap();
    let chain = format!("{}{}", issuing.cert_pem, root.cert_pem);
    let (old_key, old_csr) = crate::tls::generate_tls_key_and_csr("d").unwrap();
    let (new_key, new_csr) = crate::tls::generate_tls_key_and_csr("d").unwrap();
    let old_cert = issuing
        .sign_device_csr(&old_csr, "7c9e6679-7425-40de-944b-e07fc1f90ae7")
        .unwrap();
    let old_presented = crate::tls::presented_chain(&old_cert.cert_pem, &chain).unwrap();
    let ca = root.cert_pem.as_bytes();
    let store = MemKeyStore::default();
    store.put(ITEM_TLS_KEY, &old_key).unwrap();
    store.put(ITEM_TLS_KEY_NEXT, &new_key).unwrap();
    store.put(ITEM_TLS_CSR_NEXT, new_csr.as_bytes()).unwrap();
    crate::client::Guide::promote_renewal_candidate(ca, Some(old_presented.as_bytes()), &store).unwrap();
    assert!(store.get(ITEM_TLS_KEY_NEXT).unwrap().is_some(), "pending renewal kept");
    assert!(store.get(ITEM_TLS_CSR_NEXT).unwrap().is_some());

    let new_cert = issuing
        .sign_device_csr(&new_csr, "7c9e6679-7425-40de-944b-e07fc1f90ae7")
        .unwrap();
    let new_presented = crate::tls::presented_chain(&new_cert.cert_pem, &chain).unwrap();
    crate::client::Guide::promote_renewal_candidate(ca, Some(new_presented.as_bytes()), &store).unwrap();
    assert_eq!(store.get(ITEM_TLS_KEY).unwrap().unwrap().as_slice(), new_key.as_slice());
    assert!(store.get(ITEM_TLS_KEY_NEXT).unwrap().is_none() && store.get(ITEM_TLS_CSR_NEXT).unwrap().is_none());
}

/// T05B hook: the sender's self-drop is off by default and no production entry point sets it
/// (the `guide` CLI and `from_env` never touch it; only the acceptance driver does).
#[test]
fn sender_drop_hook_is_test_only() {
    assert_eq!(crate::p2p::P2pConfig::default().test_drop_own_channel_after, None);
    assert_eq!(
        crate::p2p::P2pConfig::from_env().and_then(|c| c.test_drop_own_channel_after),
        None
    );
    let cli = include_str!("bin/guide.rs");
    assert!(!cli.contains("test_drop_own_channel_after"));
    let p2p = include_str!("p2p.rs");
    let from_env = &p2p[p2p.find("pub fn from_env").unwrap()..];
    let from_env = &from_env[..from_env.find("\n    }\n").unwrap()];
    assert!(!from_env.contains("test_drop"), "from_env must not read the hook");
}
