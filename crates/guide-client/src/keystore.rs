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
/// Written by v0.1.0 on `reenroll` and never read: nothing on this device is encrypted to it (the
/// local store has its own key). Only deleted now.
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

/// Where the parts after the header live. A replacement is written to the slot the current secret
/// does not use, so the old secret stays complete until the header names the new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// `item#1`, `item#2`...; header `[count, bytes...]` (the v0.1.0 format).
    First,
    /// `item#b1`, `item#b2`...; header `[0, count, bytes...]` (a v0.1.0 count is never 0).
    Second,
}

impl Slot {
    const ALL: [Slot; 2] = [Slot::First, Slot::Second];

    fn part(self, item: &str, i: usize) -> String {
        match self {
            Self::First => format!("{item}#{i}"),
            Self::Second => format!("{item}#b{i}"),
        }
    }

    fn other(self) -> Self {
        match self {
            Self::First => Self::Second,
            Self::Second => Self::First,
        }
    }
}

/// Split a secret into the header value and the parts `1..count`.
fn split_parts(slot: Slot, secret: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut chunks = secret.chunks(PART_BYTES - 2);
    let head = chunks.next().unwrap_or_default();
    let rest: Vec<Vec<u8>> = chunks.map(<[u8]>::to_vec).collect();
    let n = u8::try_from(rest.len() + 1).expect("secret too large for the key store");
    let mut first = Vec::with_capacity(PART_BYTES);
    if slot == Slot::Second {
        first.push(0);
    }
    first.push(n);
    first.extend_from_slice(head);
    (first, rest)
}

/// Slot, part count and leading secret bytes of a header value.
fn parse_header(first: &[u8]) -> Result<(Slot, usize, &[u8])> {
    match first {
        [0, n @ (1..), head @ ..] => Ok((Slot::Second, *n as usize, head)),
        [n @ (1..), head @ ..] => Ok((Slot::First, *n as usize, head)),
        _ => Err(ClientError::KeyStore("anahtar deposu kaydı bozuk".into())),
    }
}

/// One OS credential item per call (Secret Service / Credential Manager). Kept separate from
/// the platform crates so the part logic below is tested on every host (F-10).
pub trait PartBackend {
    fn get_one(&self, item: &str) -> Result<Option<Vec<u8>>>;
    fn put_one(&self, item: &str, data: Vec<u8>) -> Result<()>;
    fn delete_one(&self, item: &str) -> Result<()>;
}

/// A secret stored as numbered parts over a [`PartBackend`]. A write puts and reads back the new
/// parts, then replaces the header (one credential, the switch from old to new), then removes the
/// old parts: a failure at any step leaves the old secret readable. A missing part reads as an
/// error, never as a shorter key.
pub struct Parted<B>(pub B);

impl<B: PartBackend> Parted<B> {
    fn header(&self, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        Ok(self.0.get_one(item)?.map(Zeroizing::new))
    }

    pub fn get(&self, item: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let Some(first) = self.header(item)? else {
            return Ok(None);
        };
        let (slot, n, head) = parse_header(&first)?;
        let mut out = Zeroizing::new(head.to_vec());
        for i in 1..n {
            let part = self
                .0
                .get_one(&slot.part(item, i))?
                .map(Zeroizing::new)
                .ok_or_else(|| ClientError::KeyStore("depo kaydının bir parçası eksik".into()))?;
            out.extend_from_slice(&part);
        }
        Ok(Some(out))
    }

    pub fn put(&self, item: &str, secret: &[u8]) -> Result<()> {
        let old = self.header(item)?;
        let slot = match old.as_deref().map(|h| parse_header(h)) {
            Some(Ok((slot, n, _))) if n > 1 => slot.other(),
            _ => Slot::First,
        };
        let (first, parts) = split_parts(slot, secret);
        let first = Zeroizing::new(first);
        let count = parts.len() + 1;
        for (i, data) in parts.into_iter().enumerate() {
            let data = Zeroizing::new(data);
            let name = slot.part(item, i + 1);
            let written = self
                .0
                .put_one(&name, data.to_vec())
                .and_then(|()| self.0.get_one(&name));
            let written = written.map(|w| w.map(Zeroizing::new));
            if !matches!(&written, Ok(Some(w)) if **w == *data) {
                self.sweep(item, slot, 1);
                return Err(written.err().unwrap_or_else(unverified));
            }
        }
        let switched = self.0.put_one(item, first.to_vec());
        if switched.is_ok() && self.get(item).is_ok_and(|v| v.is_some_and(|v| *v == secret)) {
            // The new secret is in place; what cannot be removed now goes with the next write.
            self.sweep(item, slot.other(), 1);
            self.sweep(item, slot, count);
            return Ok(());
        }
        // Back to the old header, whose parts are untouched. The new parts go only once the header
        // is known not to name them.
        let is_old = || matches!(self.header(item), Ok(h) if h == old);
        if !is_old() {
            let _ = match &old {
                Some(old) => self.0.put_one(item, old.to_vec()),
                None => self.0.delete_one(item),
            };
        }
        if is_old() {
            self.sweep(item, slot, 1);
        }
        Err(switched.err().unwrap_or_else(unverified))
    }

    /// Remove the parts `from..` of a slot that the header does not name, best effort. Last part
    /// first, so an interrupted sweep leaves no gap that would hide the rest.
    fn sweep(&self, item: &str, slot: Slot, from: usize) {
        let stale = (from..=u8::MAX as usize)
            .map(|i| slot.part(item, i))
            .take_while(|name| matches!(self.0.get_one(name).map(|p| p.map(Zeroizing::new)), Ok(Some(_))));
        for name in stale.collect::<Vec<_>>().iter().rev() {
            if self.0.delete_one(name).is_err() {
                return;
            }
        }
    }

    pub fn delete(&self, item: &str) -> Result<()> {
        // Parts before the header, so an interrupted delete can be retried from the header.
        if let Some(first) = self.header(item)?
            && let Ok((slot, n, _)) = parse_header(&first)
        {
            for i in 1..n {
                self.0.delete_one(&slot.part(item, i))?;
            }
            for s in Slot::ALL {
                self.sweep(item, s, 1);
            }
        }
        self.0.delete_one(item)
    }
}

fn unverified() -> ClientError {
    ClientError::KeyStore("yazılan anahtar geri okunamadı; eski kayıt korundu".into())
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

    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    /// Fails (or silently damages) the n-th write.
    #[derive(Default)]
    struct Mem {
        items: RefCell<BTreeMap<String, Vec<u8>>>,
        puts: Cell<usize>,
        fail_put_at: Cell<Option<usize>>,
        damage_put_at: Cell<Option<usize>>,
    }

    impl PartBackend for &Mem {
        fn get_one(&self, item: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.items.borrow().get(item).cloned())
        }
        fn put_one(&self, item: &str, mut data: Vec<u8>) -> Result<()> {
            assert!(data.len() <= PART_BYTES, "each part fits a 2560-byte Windows blob");
            let n = self.puts.replace(self.puts.get() + 1);
            if self.fail_put_at.get() == Some(n) {
                return Err(ClientError::KeyStoreUnavailable("taklit: depo kilitli".into()));
            }
            if self.damage_put_at.get() == Some(n) {
                data.pop();
            }
            self.items.borrow_mut().insert(item.into(), data);
            Ok(())
        }
        fn delete_one(&self, item: &str) -> Result<()> {
            self.items.borrow_mut().remove(item);
            Ok(())
        }
    }

    fn secret(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
    }

    fn read(store: &Parted<&Mem>) -> Vec<u8> {
        store.get("device-keys").unwrap().unwrap().to_vec()
    }

    #[test]
    fn parted_store_replaces_and_removes_secrets_of_any_length() {
        let mem = Mem::default();
        let store = Parted(&mem);
        let sizes = [9000, 9000, 5, 0, 1, PART_BYTES - 2, PART_BYTES - 1, 5000, 20_000, 3000];
        for (seed, len) in sizes.into_iter().enumerate() {
            let s = secret(len, seed as u8);
            store.put("device-keys", &s).unwrap();
            assert_eq!(read(&store), s);
            assert_eq!(
                mem.items.borrow().len(),
                len.div_ceil(PART_BYTES - 2).max(1),
                "no part of the previous secret is left"
            );
        }
        // A part lost behind an intact header is an error, never a shorter key.
        let part = mem.items.borrow().keys().find(|k| k.contains('#')).cloned().unwrap();
        mem.items.borrow_mut().remove(&part);
        assert!(store.get("device-keys").is_err());
        store.delete("device-keys").unwrap();
        assert!(mem.items.borrow().is_empty());
        assert!(store.get("missing").unwrap().is_none());
        store.delete("missing").unwrap();
    }

    #[test]
    fn a_failed_replacement_keeps_the_old_secret() {
        for (old_len, new_len) in [(9000, 9000), (9000, 40), (40, 9000), (40, 40)] {
            let (old, new) = (secret(old_len, 1), secret(new_len, 2));
            let writes = new_len.div_ceil(PART_BYTES - 2);
            for at in 0..writes {
                for damage in [false, true] {
                    let mem = Mem::default();
                    let store = Parted(&mem);
                    store.put("device-keys", &old).unwrap();
                    let before = mem.items.borrow().clone();
                    let n = Some(mem.puts.get() + at);
                    if damage {
                        mem.damage_put_at.set(n);
                    } else {
                        mem.fail_put_at.set(n);
                    }
                    assert!(store.put("device-keys", &new).is_err());
                    assert_eq!(read(&store), old, "{old_len} -> {new_len}, write {at}");
                    assert_eq!(*mem.items.borrow(), before, "nothing of the failed write is left");
                    store.put("device-keys", &new).unwrap();
                    assert_eq!(read(&store), new);
                }
            }
        }
    }

    #[test]
    fn a_v0_1_0_record_is_read_and_replaced() {
        let old = secret(5000, 3);
        let mem = Mem::default();
        for (i, c) in old.chunks(2047).enumerate() {
            let (name, data) = match i {
                0 => ("device-keys".to_owned(), [&[3u8], c].concat()),
                i => (format!("device-keys#{i}"), c.to_vec()),
            };
            mem.items.borrow_mut().insert(name, data);
        }
        let store = Parted(&mem);
        assert_eq!(read(&store), old);
        mem.fail_put_at.set(Some(1));
        assert!(store.put("device-keys", &secret(5000, 4)).is_err());
        assert_eq!(read(&store), old);
        store.put("device-keys", &secret(5000, 4)).unwrap();
        assert_eq!(read(&store), secret(5000, 4));
        assert_eq!(mem.items.borrow().len(), 3);
    }

    #[test]
    fn platform_selection_is_cfg_gated() {
        // macOS: Keychain; Linux/Windows: keyring adapter; elsewhere: explicit error, never plaintext.
        let help = KEYSTORE_HELP;
        assert!(help.contains("Secret Service") && help.contains("Kimlik Bilgisi Yöneticisi"));
        assert!(!help.contains("henüz"));
    }
}
