//! GUIDE headless client (A6): profile, OS-protected key store, edge SDK,
//! send/receive pipelines, realtime events. Used by the `guide` CLI and the
//! future desktop GUI (see `docs/desktop/client.md`).

pub mod api;
pub mod backoff;
pub mod client;
pub mod error;
pub mod fsutil;
pub mod journal;
pub mod keystore;
pub mod localstore;
pub mod messaging;
pub mod p2p;
pub mod profile;
pub mod publish;
pub mod recv;
pub mod spool;
pub mod tls;
pub mod transport;
pub mod ws;

#[cfg(test)]
mod tests;

pub use client::{ChatSummary, Guide, Progress, ProgressSink, ReceiveOutcome, SendHandle};
pub use error::{ClientError, PendingTrust, Result, Surface};
pub use keystore::{KeyStore, os_keystore};
pub use profile::{Config, Profile, TrustDecision, TrustStatus};

/// Fingerprint for reading aloud: groups of 4 characters separated by spaces.
pub fn group_fingerprint(fp: &str) -> String {
    fp.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
#[test]
fn fingerprint_groups_of_four() {
    assert_eq!(group_fingerprint("abcdefghij"), "abcd efgh ij");
}
