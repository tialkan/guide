//! NON-RUNNABLE SKETCH of an end-to-end test against a running edge (A0 completes it).
//! Missing piece: the in-memory `TestStore`s must be seeded with each profile's device key
//! bundle and TLS key (from the A0 harness, never the real Keychain); until then it fails.
//!
//! Env read: GUIDE_E2E_ROOT (profiles root holding enrolled+approved `alice` and `bob`
//! with config.json and device.crt.pem), GUIDE_E2E_{ALICE,BOB}_{USER,PASS}.
//! Run: cargo test -p guide-client --test e2e_edge -- --ignored

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use guide_client::{Guide, KeyStore, Profile, TrustDecision};
use guide_crypto::zeroize::Zeroizing;

#[derive(Default)]
struct TestStore(Mutex<HashMap<String, Vec<u8>>>);

impl KeyStore for TestStore {
    fn get(&self, item: &str) -> guide_client::Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.0.lock().unwrap().get(item).cloned().map(Zeroizing::new))
    }
    fn put(&self, item: &str, secret: &[u8]) -> guide_client::Result<()> {
        self.0.lock().unwrap().insert(item.into(), secret.to_vec());
        Ok(())
    }
    fn delete(&self, item: &str) -> guide_client::Result<()> {
        self.0.lock().unwrap().remove(item);
        Ok(())
    }
    fn describe(&self) -> &'static str {
        "e2e test store"
    }
}

#[tokio::test]
#[ignore = "taslak: anahtar tohumlama A0 koşum ortamında; gerçek edge gerekli"]
async fn send_receive_one_mib_plus_one() {
    let root = std::path::PathBuf::from(std::env::var("GUIDE_E2E_ROOT").expect("GUIDE_E2E_ROOT"));
    let (ua, pa) = (
        std::env::var("GUIDE_E2E_ALICE_USER").unwrap(),
        std::env::var("GUIDE_E2E_ALICE_PASS").unwrap(),
    );
    let (ub, pb) = (
        std::env::var("GUIDE_E2E_BOB_USER").unwrap(),
        std::env::var("GUIDE_E2E_BOB_PASS").unwrap(),
    );
    let alice_store: Arc<dyn KeyStore> = Arc::new(TestStore::default());
    let bob_store: Arc<dyn KeyStore> = Arc::new(TestStore::default());
    // Seeding of device/TLS keys into the stores is environment-specific (A0 harness).
    let mut alice = Guide::open(Profile::open_in(&root, "alice").unwrap(), alice_store)
        .await
        .unwrap();
    let mut bob = Guide::open(Profile::open_in(&root, "bob").unwrap(), bob_store)
        .await
        .unwrap();
    alice.login(&ua, &pa).await.unwrap();
    let me_b = bob.login(&ub, &pb).await.unwrap();
    let to = alice
        .resolve_recipient(&me_b.device_id.unwrap().to_string())
        .await
        .unwrap();
    let src = root.join("in.bin");
    std::fs::write(&src, vec![7u8; 1_048_577]).unwrap();
    let v = alice
        .send_file(
            &to,
            TrustDecision {
                accept_new: true,
                accept_changed: false,
            },
            &src,
        )
        .await
        .unwrap();
    let out_dir = root.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let o = bob.receive(v.transfer_id, &out_dir).await.unwrap();
    assert!(o.receipt_sent);
    assert_eq!(std::fs::read(&o.path).unwrap(), std::fs::read(&src).unwrap());
}
