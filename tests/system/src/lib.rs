//! GUIDE A8 acceptance driver (kılavuz bölüm 10).
//!
//! Real processes only: the `guide-edge` binary is started as a separate process on its own
//! port with its own data directory on a small APFS disk image; clients are the
//! `guide-client` library (in-process, or as separate `acceptance agent ...` processes).
//! Secrets of the test profiles live in [`keystore::FileKeyStore`], which exists only in this
//! test crate and can never be selected by the production `guide` binary.

pub mod admin;
pub mod agent;
pub mod cases;
pub mod compat;
pub mod desktop_cases;
pub mod disk;
pub mod edge;
pub mod evidence;
pub mod keystore;
pub mod load;
pub mod member;
pub mod msgcases;
pub mod opscases;
pub mod p2pcases;
pub mod util;

pub type R<T> = std::result::Result<T, String>;

pub trait Ctx<T> {
    fn ctx(self, what: &str) -> R<T>;
}

impl<T, E: std::fmt::Display> Ctx<T> for std::result::Result<T, E> {
    fn ctx(self, what: &str) -> R<T> {
        self.map_err(|e| format!("{what}: {e}"))
    }
}

/// Workspace root (two levels above this crate).
pub fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}
