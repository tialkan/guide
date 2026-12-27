//! GUIDE edge integration tests over real rustls TLS 1.3, real SQLite files and real disk.

mod support;

#[path = "guide/findings.rs"]
mod findings;
#[path = "guide/hardening.rs"]
mod hardening;
#[path = "guide/identity.rs"]
mod identity;
#[path = "guide/issuing_ca.rs"]
mod issuing_ca;
#[path = "guide/ldap.rs"]
mod ldap;
#[path = "guide/listener.rs"]
mod listener;
#[path = "guide/messaging.rs"]
mod messaging;
#[path = "guide/panel.rs"]
mod panel;
#[path = "guide/read_receipts.rs"]
mod read_receipts;
#[path = "guide/review.rs"]
mod review;
#[path = "guide/transfers.rs"]
mod transfers;
