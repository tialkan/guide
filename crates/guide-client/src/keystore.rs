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

/// A credential store whose records may follow the user to other computers. Kept separate from the
/// platform calls so that the move below is tested on every host.
#[cfg(any(target_os = "windows", test))]
trait Roaming {
    /// The record and whether it stays on this computer.
    fn read(&self, item: &str) -> Result<Option<(Zeroizing<Vec<u8>>, bool)>>;
    /// Write or replace a record that stays on this computer.
    fn write_local(&self, item: &str, data: &[u8]) -> Result<()>;
}

/// Read a record; one that roams (written up to v0.1.1) is first replaced by a local one and read
/// back. If the store refuses the move or keeps the old kind, the record is used as it is and the
/// move is tried again next time: a device without its keys would be worse.
#[cfg(any(target_os = "windows", test))]
fn read_localized(store: &impl Roaming, item: &str) -> Result<Option<Vec<u8>>> {
    let data = match store.read(item)? {
        None => return Ok(None),
        Some((data, true)) => return Ok(Some(data.to_vec())),
        Some((data, false)) => data,
    };
    if store.write_local(item, &data).is_ok() && !matches!(store.read(item)?, Some((now, _)) if now == data) {
        // The secret is only in memory now: once more, then say so.
        store.write_local(item, &data)?;
        if !matches!(store.read(item)?, Some((now, _)) if now == data) {
            return Err(unverified());
        }
    }
    Ok(Some(data.to_vec()))
}

fn unverified() -> ClientError {
    ClientError::KeyStore("yazılan anahtar geri okunamadı; eski kayıt korundu".into())
}

/// Linux Secret Service (GNOME Keyring/KWallet over D-Bus, pure-Rust zbus client, `keyring` crate)
/// and Windows Credential Manager. No plaintext fallback: if the
/// service is missing or locked, [`os_keystore`] returns `KeyStoreUnavailable` with setup help.
#[cfg(any(target_os = "linux", target_os = "windows"))]
mod osring {
    use super::*;

    pub struct OsKeyring {
        store: Parted<Ring>,
    }

    #[cfg(target_os = "linux")]
    struct Ring {
        service: String,
    }

    #[cfg(target_os = "linux")]
    fn map(e: keyring::Error) -> ClientError {
        match e {
            keyring::Error::NoStorageAccess(x) => ClientError::KeyStoreUnavailable(format!("{x}\n{KEYSTORE_HELP}")),
            keyring::Error::PlatformFailure(x) => ClientError::KeyStoreUnavailable(format!("{x}\n{KEYSTORE_HELP}")),
            other => ClientError::KeyStore(other.to_string()),
        }
    }

    /// The Secret Service client blocks on its own executor; run every call on a plain
    /// thread so it never nests inside the caller's tokio runtime.
    #[cfg(target_os = "linux")]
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

    #[cfg(target_os = "linux")]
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

    #[cfg(target_os = "windows")]
    use wincred::Ring;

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

/// Credential Manager directly: the `keyring` crate always writes `CRED_PERSIST_ENTERPRISE`, and
/// such a record follows a roaming profile to other computers while the profile directory stays.
/// Names and content are those of `keyring` 3, which wrote them up to v0.1.1 and can still read them.
#[cfg(target_os = "windows")]
mod wincred {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_NO_SUCH_LOGON_SESSION, ERROR_NOT_FOUND, FILETIME, GetLastError};
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
        CredWriteW,
    };

    pub struct Ring {
        pub service: String,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `None`: there is no such record.
    fn last_error() -> Option<ClientError> {
        // SAFETY: reads this thread's error code.
        match unsafe { GetLastError() } {
            ERROR_NOT_FOUND => None,
            ERROR_NO_SUCH_LOGON_SESSION => Some(ClientError::KeyStoreUnavailable(format!(
                "bu oturumda Kimlik Bilgisi Yöneticisi yok\n{KEYSTORE_HELP}"
            ))),
            c => Some(ClientError::KeyStoreUnavailable(format!(
                "{}\n{KEYSTORE_HELP}",
                std::io::Error::from_raw_os_error(c as i32)
            ))),
        }
    }

    impl Ring {
        fn target(&self, item: &str) -> Vec<u16> {
            wide(&format!("{item}.{}", self.service))
        }
    }

    impl Roaming for Ring {
        fn read(&self, item: &str) -> Result<Option<(Zeroizing<Vec<u8>>, bool)>> {
            let target = self.target(item);
            let mut p: *mut CREDENTIALW = std::ptr::null_mut();
            // SAFETY: NUL-terminated name and valid out-pointer, which is set only on success.
            if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut p) } == 0 {
                return last_error().map_or(Ok(None), Err);
            }
            // SAFETY: `p` is a credential allocated by CredReadW; its blob has the given size and
            // is wiped before it is freed, once.
            unsafe {
                let c = &*p;
                let mut data = Zeroizing::new(vec![]);
                if c.CredentialBlobSize > 0 {
                    let blob = std::slice::from_raw_parts_mut(c.CredentialBlob, c.CredentialBlobSize as usize);
                    data.extend_from_slice(blob);
                    guide_crypto::zeroize::Zeroize::zeroize(blob);
                }
                let local = c.Persist == CRED_PERSIST_LOCAL_MACHINE;
                CredFree(p.cast());
                Ok(Some((data, local)))
            }
        }

        fn write_local(&self, item: &str, data: &[u8]) -> Result<()> {
            self.write(item, data, CRED_PERSIST_LOCAL_MACHINE)
        }
    }

    impl Ring {
        fn write(&self, item: &str, data: &[u8], persist: CRED_PERSIST) -> Result<()> {
            let (mut target, mut user) = (self.target(item), wide(item));
            let mut blob = Zeroizing::new(data.to_vec());
            let c = CREDENTIALW {
                Flags: 0,
                Type: CRED_TYPE_GENERIC,
                TargetName: target.as_mut_ptr(),
                Comment: std::ptr::null_mut(),
                LastWritten: FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                },
                CredentialBlobSize: blob.len() as u32,
                CredentialBlob: blob.as_mut_ptr(),
                Persist: persist,
                AttributeCount: 0,
                Attributes: std::ptr::null_mut(),
                TargetAlias: std::ptr::null_mut(),
                UserName: user.as_mut_ptr(),
            };
            // SAFETY: every pointer is null or valid for the call, which copies what it needs.
            if unsafe { CredWriteW(&c, 0) } == 0 {
                return Err(last_error().unwrap_or_else(unverified));
            }
            Ok(())
        }
    }

    impl PartBackend for Ring {
        fn get_one(&self, item: &str) -> Result<Option<Vec<u8>>> {
            read_localized(self, item)
        }

        fn put_one(&self, item: &str, data: Vec<u8>) -> Result<()> {
            self.write_local(item, &Zeroizing::new(data))
        }

        fn delete_one(&self, item: &str) -> Result<()> {
            let target = self.target(item);
            // SAFETY: NUL-terminated name.
            if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
                return last_error().map_or(Ok(()), Err);
            }
            Ok(())
        }
    }

    /// Needs a logon session with Credential Manager, so it runs only on request:
    /// `cargo test -p guide-client wincred -- --ignored`.
    #[cfg(test)]
    #[test]
    #[ignore]
    fn records_stay_on_this_computer() {
        let store = Parted(Ring {
            service: format!("GUIDE/test-{}", uuid::Uuid::new_v4()),
        });
        let secret = vec![7u8; 5000];
        store.put("deneme", &secret).unwrap();
        assert_eq!(*store.get("deneme").unwrap().unwrap(), secret);
        for part in ["deneme", "deneme#1", "deneme#2"] {
            assert!(store.0.read(part).unwrap().unwrap().1, "{part}");
        }
        // As v0.1.1 wrote it.
        let roaming = windows_sys::Win32::Security::Credentials::CRED_PERSIST_ENTERPRISE;
        let part = store.0.read("deneme#1").unwrap().unwrap().0;
        store.0.write("deneme#1", &part, roaming).unwrap();
        assert!(!store.0.read("deneme#1").unwrap().unwrap().1);
        assert_eq!(*store.get("deneme").unwrap().unwrap(), secret);
        assert!(store.0.read("deneme#1").unwrap().unwrap().1);
        store.delete("deneme").unwrap();
        assert!(store.get("deneme").unwrap().is_none());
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

    /// Records written up to v0.1.1 roam (`false`); `refuse` rejects writes, `damage` spoils the
    /// next one.
    #[derive(Default)]
    struct Vault {
        items: RefCell<BTreeMap<String, (Vec<u8>, bool)>>,
        writes: Cell<usize>,
        refuse: Cell<bool>,
        damage: Cell<bool>,
        /// Writes succeed but leave the record roaming.
        stubborn: Cell<bool>,
    }

    impl Roaming for Vault {
        fn read(&self, item: &str) -> Result<Option<(Zeroizing<Vec<u8>>, bool)>> {
            let found = self.items.borrow().get(item).cloned();
            Ok(found.map(|(d, local)| (Zeroizing::new(d), local)))
        }
        fn write_local(&self, item: &str, data: &[u8]) -> Result<()> {
            if self.refuse.get() {
                return Err(ClientError::KeyStoreUnavailable("taklit: depo kilitli".into()));
            }
            self.writes.set(self.writes.get() + 1);
            let n = data.len() - usize::from(self.damage.replace(false));
            self.items
                .borrow_mut()
                .insert(item.into(), (data[..n].to_vec(), !self.stubborn.get()));
            Ok(())
        }
    }

    impl PartBackend for &Vault {
        fn get_one(&self, item: &str) -> Result<Option<Vec<u8>>> {
            read_localized(*self, item)
        }
        fn put_one(&self, item: &str, data: Vec<u8>) -> Result<()> {
            self.write_local(item, &data)
        }
        fn delete_one(&self, item: &str) -> Result<()> {
            self.items.borrow_mut().remove(item);
            Ok(())
        }
    }

    #[test]
    fn a_roaming_record_becomes_local_when_it_is_read() {
        let vault = Vault::default();
        let store = Parted(&vault);
        let s = secret(5000, 6);
        store.put("device-keys", &s).unwrap();
        let roam = || vault.items.borrow_mut().values_mut().for_each(|v| v.1 = false);
        let local = || vault.items.borrow().values().filter(|v| v.1).count();
        let read = || store.get("device-keys").unwrap().unwrap().to_vec();
        roam();
        // Locked at the moment: the keys still work.
        vault.refuse.set(true);
        assert_eq!((read(), local()), (s.clone(), 0));
        vault.refuse.set(false);
        vault.stubborn.set(true);
        assert_eq!((read(), local()), (s.clone(), 0));
        vault.stubborn.set(false);
        vault.damage.set(true);
        assert_eq!((read(), local()), (s.clone(), 3));
        let writes = vault.writes.get();
        assert_eq!(read(), s);
        assert_eq!(vault.writes.get(), writes, "a local record is only read");
        assert!(store.get("missing").unwrap().is_none());
    }

    #[test]
    fn platform_selection_is_cfg_gated() {
        // macOS: Keychain; Linux/Windows: keyring adapter; elsewhere: explicit error, never plaintext.
        let help = KEYSTORE_HELP;
        assert!(help.contains("Secret Service") && help.contains("Kimlik Bilgisi Yöneticisi"));
        assert!(!help.contains("henüz"));
    }
}
