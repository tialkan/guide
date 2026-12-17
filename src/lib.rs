mod app;
pub mod config;
mod console;
pub mod edge;
pub mod events;
pub mod http;
pub mod listeners;
pub mod models;
pub mod routes;
#[path = "../database/seeders/mod.rs"]
pub mod seeders;
pub mod services;
pub mod signaling;
/// Test harness (F-26): compiled only for tests and the `testing` feature, never into the
/// production binary.
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod transfers;

pub use app::{configure, create};
