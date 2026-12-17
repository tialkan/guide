//! Test-only file KeyStore (0600 files in a private per-run directory on the test disk
//! image). Lives only in this test crate; the production `guide` binary cannot select it.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use guide_client::{ClientError, KeyStore};
use guide_crypto::zeroize::Zeroizing;

pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }
    #[allow(clippy::result_large_err)] // guide_client::Result is the KeyStore trait's error type
    fn path(&self, item: &str) -> guide_client::Result<PathBuf> {
        if item.is_empty() || !item.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(ClientError::KeyStore("geçersiz öğe adı".into()));
        }
        Ok(self.dir.join(item))
    }
}

impl KeyStore for FileKeyStore {
    fn get(&self, item: &str) -> guide_client::Result<Option<Zeroizing<Vec<u8>>>> {
        match std::fs::read(self.path(item)?) {
            Ok(b) => Ok(Some(Zeroizing::new(b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ClientError::KeyStore(e.to_string())),
        }
    }
    fn put(&self, item: &str, secret: &[u8]) -> guide_client::Result<()> {
        use std::io::Write;
        let p = self.path(item)?;
        let tmp = p.with_extension("tmp");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| ClientError::KeyStore(e.to_string()))?;
        f.write_all(secret)
            .and_then(|_| f.sync_all())
            .map_err(|e| ClientError::KeyStore(e.to_string()))?;
        std::fs::rename(&tmp, &p).map_err(|e| ClientError::KeyStore(e.to_string()))
    }
    fn delete(&self, item: &str) -> guide_client::Result<()> {
        match std::fs::remove_file(self.path(item)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(ClientError::KeyStore(e.to_string())),
            _ => Ok(()),
        }
    }
    fn describe(&self) -> &'static str {
        "A8 test dosya deposu (yalnız test)"
    }
}
