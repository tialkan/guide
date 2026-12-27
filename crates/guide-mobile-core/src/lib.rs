//! GUIDE mobile core (ADR 0011): `guide-client` exposed to Swift (iOS) and Kotlin (Android)
//! through UniFFI. Native UI on top; secrets in the platform store ([`SecretStore`]); no P2P.

mod core;
mod model;
mod probe;
mod store;

pub use crate::core::GuideCore;
pub use model::*;
pub use store::{SecretStore, SecretStoreError};

uniffi::setup_scaffolding!();
