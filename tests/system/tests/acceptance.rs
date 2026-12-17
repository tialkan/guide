//! `cargo test -p guide-system`: the short cases against a real edge process (one at a time).
//! The longer or partial cases (T04, T05B, T07 with the test-clock edge, T10–T13, M01–M06) run
//! with `cargo run -p guide-system --bin acceptance -- --suite local | --case <id>`.

use std::path::Path;
use std::sync::Mutex;

use guide_system::cases::run_case;
use guide_system::evidence::{Run, Status};

static SERIAL: Mutex<()> = Mutex::new(());

fn case(id: &str) {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut run = Run::new(id, format!("cargo test -p guide-system {id}")).unwrap();
    let st = rt
        .block_on(run_case(&mut run, id, Path::new(env!("CARGO_BIN_EXE_acceptance"))))
        .unwrap();
    println!("{}", run.summary());
    assert_eq!(st, Status::Pass, "{id} geçmedi; kanıt: {}", run.dir.display());
}

#[test]
fn t01_local_install() {
    case("T01")
}
#[test]
fn t02_identity() {
    case("T02")
}
#[test]
fn t03_sizes_names() {
    case("T03")
}
#[test]
fn t05_online_tcp_fallback() {
    case("T05")
}
#[test]
fn t06_k2_offline_restart() {
    case("T06")
}
#[test]
fn t08_corrupt_chunk() {
    case("T08")
}
#[test]
fn t09_reject_cancel_lease() {
    case("T09")
}
