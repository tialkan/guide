//! Platform secret store implemented in Swift (iOS Keychain) or Kotlin (Android Keystore),
//! bridged to `guide_client::KeyStore`. There is no file fallback: an error from the platform
//! store stops the operation (same rule as `guide_client::keystore`).

use std::sync::Arc;

use guide_client::{ClientError, KeyStore};
use guide_crypto::zeroize::Zeroizing;

/// Errors a platform store reports back to Rust.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SecretStoreError {
    /// Store locked or not usable yet (e.g. iOS before first unlock): retry later, never fall back.
    #[error("anahtar deposu kullanılamıyor: {message}")]
    Unavailable { message: String },
    #[error("anahtar deposu hatası: {message}")]
    Failed { message: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for SecretStoreError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed { message: e.reason }
    }
}

/// Implemented on the platform side. `item` is a short ASCII name (`device-keys`, `tls-key`,
/// `refresh-token`, ...), unique within one profile; values are opaque bytes (a few KB at most).
/// - `get`: the stored bytes, or `None` if the item does not exist.
/// - `set`: create or replace atomically.
/// - `delete`: remove; deleting a missing item is not an error.
///
/// iOS: Keychain generic password, service `GUIDE/<profile>`, account = `item`,
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (no iCloud sync, no backup restore).
/// Android: value sealed with a non-exportable AES-GCM key in Android Keystore, ciphertext in
/// app-private storage. Never a plain file, never synced.
#[uniffi::export(with_foreign)]
pub trait SecretStore: Send + Sync {
    fn get(&self, item: String) -> Result<Option<Vec<u8>>, SecretStoreError>;
    fn set(&self, item: String, value: Vec<u8>) -> Result<(), SecretStoreError>;
    fn delete(&self, item: String) -> Result<(), SecretStoreError>;
}

pub(crate) struct PlatformKeyStore(pub Arc<dyn SecretStore>);

fn map(e: SecretStoreError) -> ClientError {
    match e {
        SecretStoreError::Unavailable { message } => ClientError::KeyStoreUnavailable(message),
        SecretStoreError::Failed { message } => ClientError::KeyStore(message),
    }
}

impl KeyStore for PlatformKeyStore {
    fn get(&self, item: &str) -> guide_client::Result<Option<Zeroizing<Vec<u8>>>> {
        self.0.get(item.into()).map(|v| v.map(Zeroizing::new)).map_err(map)
    }
    fn put(&self, item: &str, secret: &[u8]) -> guide_client::Result<()> {
        self.0.set(item.into(), secret.to_vec()).map_err(map)
    }
    fn delete(&self, item: &str) -> guide_client::Result<()> {
        self.0.delete(item.into()).map_err(map)
    }
    fn describe(&self) -> &'static str {
        if cfg!(target_os = "android") {
            "Android Keystore"
        } else {
            "iOS Anahtar Zinciri"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Locked;
    impl SecretStore for Locked {
        fn get(&self, _: String) -> Result<Option<Vec<u8>>, SecretStoreError> {
            Err(SecretStoreError::Unavailable {
                message: "ilk kilit açılmadı".into(),
            })
        }
        fn set(&self, _: String, _: Vec<u8>) -> Result<(), SecretStoreError> {
            Err(SecretStoreError::Failed {
                message: "yazılamadı".into(),
            })
        }
        fn delete(&self, _: String) -> Result<(), SecretStoreError> {
            Ok(())
        }
    }

    /// A failing platform store is an error for the client, never a silent fallback.
    #[test]
    fn platform_errors_reach_the_client() {
        let s = PlatformKeyStore(Arc::new(Locked));
        assert_eq!(s.get("tls-key").unwrap_err().code(), "KEYSTORE_UNAVAILABLE");
        assert_eq!(s.put("tls-key", b"x").unwrap_err().code(), "KEYSTORE");
        s.delete("tls-key").unwrap();
    }
}
