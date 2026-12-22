//! Hook for a custom direct (P2P) transport on the sending side (`Guide::with_direct_transport`).
//! The built-in WebRTC engine lives in `p2p.rs` and does not go through this trait.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use guide_contracts::{Envelope, RouteReason, TransferView};

use crate::error::Result;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectOutcome {
    /// Recipient acknowledged all chunks; edge will close with the receipt.
    Completed,
    /// Direct path unusable: report this reason on the route API, then TCP.
    Fallback(RouteReason),
}

/// Sends the same sealed spool bytes over a direct channel. Must never re-encrypt.
pub trait DirectTransport: Send + Sync {
    fn attempt<'a>(
        &'a self,
        transfer: &'a TransferView,
        envelope: &'a Envelope,
        spool_dir: &'a Path,
    ) -> BoxFuture<'a, Result<DirectOutcome>>;
}
