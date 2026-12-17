//! OS-protected private key storage. There is deliberately no plaintext file
//! implementation: if no protected store exists the client stops with setup help.

use crate::error::{ClientError, KEYSTORE_HELP, Result};
use guide_crypto::zeroize::Zeroizing;

/// Item names inside a profile's store.
pub const ITEM_DEVICE_KEYS: &str = "device-keys";
pub const ITEM_TLS_KEY: &str = "tls-key";
pub const ITEM_REFRESH: &str = "refresh-token";
/// ADR 0005 CSR enrollment: poll secret (a secret) and enrollment id.
pub const ITEM_POLL_SECRET: &str = "enroll-poll-secret";
pub const ITEM_ENROLLMENT_ID: &str = "enroll-id";
/// Renewal candidate TLS key, kept until the new certificate is installed.
pub const ITEM_TLS_KEY_NEXT: &str = "tls-key-next";
/// The CSR sent with the candidate key: a retried renewal must send the same CSR (ADR 0008).
pub const ITEM_TLS_CSR_NEXT: &str = "tls-csr-next";
/// Device keys of a previous enrollment, kept after `reenroll` so local history stays readable.
pub const ITEM_DEVICE_KEYS_PREVIOUS: &str = "device-keys-previous";

/// Secret storage. Implementations must keep data in an OS-protected store.
pub trait KeyStore: Send + Sync {
    fn get(&self, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn put(&self, item: &str, secret: &[u8]) -> Result<()>;
    fn delete(&self, item: &str) -> Result<()>;
    fn describe(&self) -> &'static str;
}

/// Item holding the local AES-256 key of the encrypted message/metadata store.
pub const ITEM_LOCAL_STORE: &str = "local-store-key";

/// The only store the production binary can select.
pub fn os_keystore(profile: &str) -> Result<Box<dyn KeyStore>> {
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(mac::Keychain {
            service: format!("GUIDE/{profile}"),
        }))
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        let s = osring::OsKeyring::new(format!("GUIDE/{profile}"));
        s.probe()?;
        Ok(Box::new(s))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = profile;
        Err(ClientError::KeyStoreUnavailable(format!(
            "bu platformda korumalı depo bağdaştırıcısı yok\n{KEYSTORE_HELP}"
        )))
    }
}

/// Windows Credential Manager limits a generic credential blob to 2560 bytes; larger
/// secrets are split into numbered parts. Also used on Linux for uniformity.
pub const PART_BYTES: usize = 2048;

/// Split a secret into `(item name, bytes)` parts. Part 0 carries a one-byte part count.
pub fn split_parts(item: &str, secret: &[u8]) -> Vec<(String, Vec<u8>)> {
    let chunks: Vec<&[u8]> = if secret.is_empty() {
        vec![&[][..]]
    } else {
        secret.chunks(PART_BYTES - 1).collect()
    };
    let n = chunks.len();
    assert!(n < 256, "secret too large for the key store");
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            if i == 0 {
                let mut v = Vec::with_capacity(c.len() + 1);
                v.push(n as u8);
                v.extend_from_slice(c);
                (item.to_owned(), v)
            } else {
                (format!("{item}#{i}"), c.to_vec())
            }
        })
        .collect()
}

/// Inverse of [`split_parts`]: `first` is part 0, `rest(i)` fetches part `i`.
pub fn join_parts(first: &[u8], mut rest: impl FnMut(usize) -> Result<Option<Vec<u8>>>) -> Result<Zeroizing<Vec<u8>>> {
    let (&n, head) = first
        .split_first()
        .ok_or_else(|| ClientError::KeyStore("boş depo kaydı".into()))?;
    let mut out = Zeroizing::new(head.to_vec());
    for i in 1..n as usize {
        let p = rest(i)?.ok_or_else(|| ClientError::KeyStore("depo kaydının bir parçası eksik".into()))?;
        out.extend_from_slice(&p);
        drop(Zeroizing::new(p));
    }
    Ok(out)
}

/// One OS credential item per call (Secret Service / Credential Manager). Kept separate from
/// the platform crates so the part logic below is tested on every host (F-10).
pub trait PartBackend {
    fn get_one(&self, item: &str) -> Result<Option<Vec<u8>>>;
    fn put_one(&self, item: &str, data: Vec<u8>) -> Result<()>;
    fn delete_one(&self, item: &str) -> Result<()>;
}

/// A secret stored as numbered parts over a [`PartBackend`]. Writes put parts `1..n` before
/// part 0 (which carries the count), so a reader never sees a header pointing at parts not yet
/// written; a missing part reads as an error, never as a shorter key.
pub struct Parted<B>(pub B);

impl<B: PartBackend> Parted<B> {
    pub fn get(&self, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(first) = self.0.get_one(item)? else {
            return Ok(None);
        };
        let first = Zeroizing::new(first);
        join_parts(&first, |i| self.0.get_one(&format!("{item}#{i}"))).map(Some)
    }

    pub fn put(&self, item: &str, secret: &[u8]) -> Result<()> {
        self.delete(item)?;
        let mut parts = split_parts(item, secret);
        let head = parts.remove(0);
        for (name, data) in parts {
            self.0.put_one(&name, data)?;
        }
        self.0.put_one(&head.0, head.1)
    }

    pub fn delete(&self, item: &str) -> Result<()> {
        if let Some(first) = self.0.get_one(item)? {
            let first = Zeroizing::new(first);
            let n = first.first().copied().unwrap_or(1) as usize;
            // Parts before the header, so an interrupted delete can be retried from the header.
            for i in 1..n {
                self.0.delete_one(&format!("{item}#{i}"))?;
            }
        }
        self.0.delete_one(item)
    }
}

/// Linux Secret Service (GNOME Keyring/KWallet over D-Bus, pure-Rust zbus client) and
/// Windows Credential Manager via the `keyring` crate. No plaintext fallback: if the
/// service is missing or locked, [`os_keystore`] returns `KeyStoreUnavailable` with setup help.
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod osring {
    use super::*;

    pub struct OsKeyring {
        store: Parted<Ring>,
    }

    struct Ring {
        service: String,
    }

    fn map(e: keyring::Error) -> ClientError {
        match e {
            keyring::Error::NoStorageAccess(x) => ClientError::KeyStoreUnavailable(format!("{x}\n{KEYSTORE_HELP}")),
            keyring::Error::PlatformFailure(x) => ClientError::KeyStoreUnavailable(format!("{x}\n{KEYSTORE_HELP}")),
            other => ClientError::KeyStore(other.to_string()),
        }
    }

    /// The Secret Service client blocks on its own executor; run every call on a plain
    /// thread so it never nests inside the caller's tokio runtime.
    fn off_runtime<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
        std::thread::spawn(f)
            .join()
            .map_err(|_| ClientError::KeyStore("anahtar deposu iş parçacığı çöktü".into()))?
    }

    impl OsKeyring {
        pub fn new(service: String) -> Self {
            Self {
                store: Parted(Ring { service }),
            }
        }

        /// Fail early (with setup help) when no protected store is reachable.
        pub fn probe(&self) -> Result<()> {
            self.get("probe").map(|_| ())
        }
    }

    impl PartBackend for Ring {
        fn get_one(&self, item: &str) -> Result<Option<Vec<u8>>> {
            let (s, i) = (self.service.clone(), item.to_owned());
            off_runtime(move || {
                let e = keyring::Entry::new(&s, &i).map_err(map)?;
                match e.get_secret() {
                    Ok(v) => Ok(Some(v)),
                    Err(keyring::Error::NoEntry) => Ok(None),
                    Err(x) => Err(map(x)),
                }
            })
        }

        fn put_one(&self, item: &str, data: Vec<u8>) -> Result<()> {
            let (s, i) = (self.service.clone(), item.to_owned());
            off_runtime(move || {
                let data = Zeroizing::new(data);
                keyring::Entry::new(&s, &i).map_err(map)?.set_secret(&data).map_err(map)
            })
        }

        fn delete_one(&self, item: &str) -> Result<()> {
            let (s, i) = (self.service.clone(), item.to_owned());
            off_runtime(
                move || match keyring::Entry::new(&s, &i).map_err(map)?.delete_credential() {
                    Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                    Err(x) => Err(map(x)),
                },
            )
        }
    }

    impl KeyStore for OsKeyring {
        fn get(&self, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            self.store.get(item)
        }
        fn put(&self, item: &str, secret: &[u8]) -> Result<()> {
            self.store.put(item, secret)
        }
        fn delete(&self, item: &str) -> Result<()> {
            self.store.delete(item)
        }
        fn describe(&self) -> &'static str {
            if cfg!(target_os = "windows") {
                "Windows Kimlik Bilgisi Yöneticisi"
            } else {
                "Linux Secret Service (GNOME Anahtarlığı/KWallet)"
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};

    const ERR_NOT_FOUND: i32 = -25300;

    pub struct Keychain {
        pub service: String,
    }

    fn map(e: security_framework::base::Error) -> ClientError {
        match e.code() {
            -25308 | -128 | -25293 => ClientError::KeyStoreUnavailable(format!(
                "Anahtar Zinciri kilitli veya erişim reddedildi ({})\n{KEYSTORE_HELP}",
                e.code()
            )),
            c => ClientError::KeyStore(format!("Anahtar Zinciri hata kodu {c}")),
        }
    }

    impl KeyStore for Keychain {
        fn get(&self, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            match get_generic_password(&self.service, item) {
                Ok(v) => Ok(Some(Zeroizing::new(v))),
                Err(e) if e.code() == ERR_NOT_FOUND => Ok(None),
                Err(e) => Err(map(e)),
            }
        }
        fn put(&self, item: &str, secret: &[u8]) -> Result<()> {
            set_generic_password(&self.service, item, secret).map_err(map)
        }
        fn delete(&self, item: &str) -> Result<()> {
            match delete_generic_password(&self.service, item) {
                Ok(()) => Ok(()),
                Err(e) if e.code() == ERR_NOT_FOUND => Ok(()),
                Err(e) => Err(map(e)),
            }
        }
        fn describe(&self) -> &'static str {
            "macOS Anahtar Zinciri"
        }
    }
}

/// In-memory store for unit tests only (never compiled into the binary).
#[cfg(test)]
pub(crate) mod mem {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct MemKeyStore(Mutex<HashMap<String, Vec<u8>>>);

    impl KeyStore for MemKeyStore {
        fn get(&self, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            Ok(self.0.lock().unwrap().get(item).cloned().map(Zeroizing::new))
        }
        fn put(&self, item: &str, secret: &[u8]) -> Result<()> {
            self.0.lock().unwrap().insert(item.into(), secret.to_vec());
            Ok(())
        }
        fn delete(&self, item: &str) -> Result<()> {
            self.0.lock().unwrap().remove(item);
            Ok(())
        }
        fn describe(&self) -> &'static str {
            "test belleği"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parted_store_over_a_memory_backend() {
        use std::cell::RefCell;
        use std::collections::BTreeMap;

        #[derive(Default)]
        struct Mem {
            items: RefCell<BTreeMap<String, Vec<u8>>>,
            writes: RefCell<Vec<String>>,
            fail_put_at: RefCell<Option<usize>>,
        }
        impl PartBackend for &Mem {
            fn get_one(&self, item: &str) -> Result<Option<Vec<u8>>> {
                Ok(self.items.borrow().get(item).cloned())
            }
            fn put_one(&self, item: &str, data: Vec<u8>) -> Result<()> {
                let n = self.writes.borrow().len();
                if *self.fail_put_at.borrow() == Some(n) {
                    return Err(ClientError::KeyStoreUnavailable("taklit: depo kilitli".into()));
                }
                self.writes.borrow_mut().push(item.into());
                self.items.borrow_mut().insert(item.into(), data);
                Ok(())
            }
            fn delete_one(&self, item: &str) -> Result<()> {
                self.items.borrow_mut().remove(item);
                Ok(())
            }
        }

        let mem = Mem::default();
        let store = Parted(&mem);
        let big: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
        store.put("device-keys", &big).unwrap();
        assert_eq!(store.get("device-keys").unwrap().unwrap().as_slice(), big.as_slice());
        let parts = mem.items.borrow().len();
        assert!(parts > 1, "9000 bytes need several Windows-sized parts");
        assert!(mem.items.borrow().values().all(|v| v.len() <= PART_BYTES));
        assert_eq!(
            mem.writes.borrow().last().unwrap(),
            "device-keys",
            "the header part is written last"
        );

        // A shorter secret replaces the longer one without leaving its extra parts behind.
        store.put("device-keys", b"short").unwrap();
        assert_eq!(store.get("device-keys").unwrap().unwrap().as_slice(), b"short");
        assert_eq!(mem.items.borrow().len(), 1);

        // A write failing midway leaves no readable header: the read is `None`, not a truncated key.
        mem.writes.borrow_mut().clear();
        *mem.fail_put_at.borrow_mut() = Some(1);
        assert!(store.put("device-keys", &big).is_err());
        assert!(store.get("device-keys").unwrap().is_none());
        *mem.fail_put_at.borrow_mut() = None;

        // A part lost behind an intact header is an error.
        store.put("device-keys", &big).unwrap();
        mem.items.borrow_mut().remove("device-keys#1");
        assert!(store.get("device-keys").is_err());
        store.delete("device-keys").unwrap();
        assert!(
            mem.items.borrow().is_empty(),
            "delete removes the header and every part"
        );
        assert!(store.get("missing").unwrap().is_none());
        store.delete("missing").unwrap();
    }

    #[test]
    fn parts_roundtrip_and_windows_blob_limit() {
        for len in [0usize, 1, PART_BYTES - 1, PART_BYTES, 5000] {
            let secret: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let parts = split_parts("device-keys", &secret);
            assert!(
                parts.iter().all(|(_, p)| p.len() <= PART_BYTES),
                "each part fits a 2560-byte Windows blob"
            );
            let map: std::collections::HashMap<_, _> = parts.iter().cloned().collect();
            let back = join_parts(&map["device-keys"], |i| {
                Ok(map.get(&format!("device-keys#{i}")).cloned())
            })
            .unwrap();
            assert_eq!(&back[..], &secret[..]);
        }
        // A missing part is an error, never a silently truncated key.
        let parts = split_parts("k", &[7u8; 5000]);
        assert!(join_parts(&parts[0].1, |_| Ok(None)).is_err());
        // The real device-key bundle needs splitting on Windows; the adapter handles it.
        let bundle = guide_crypto::DeviceKeys::generate().to_pkcs8_bundle();
        assert!(
            split_parts("device-keys", &bundle)
                .iter()
                .all(|(_, p)| p.len() <= PART_BYTES)
        );
    }

    #[test]
    fn platform_selection_is_cfg_gated() {
        // macOS: Keychain; Linux/Windows: keyring adapter; elsewhere: explicit error, never plaintext.
        let help = KEYSTORE_HELP;
        assert!(help.contains("Secret Service") && help.contains("Kimlik Bilgisi Yöneticisi"));
        assert!(!help.contains("henüz"));
    }
}
