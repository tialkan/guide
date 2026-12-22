//! One process per profile: the lock between the desktop app (which holds `Profile::lock`) and the
//! `guide` command, and its release when the holder dies.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use guide_client::{ClientError, Profile};

const HOLD: &str = "GUIDE_TEST_HOLD_PROFILE_LOCK";

fn guide(root: &std::path::Path, args: &[&str]) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_guide"))
        .env(guide_client::profile::PROFILE_DIR_ENV, root)
        .args(["--json", "--profile", "t"])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Not a test of its own: the child process of the test below.
#[test]
fn holder() {
    let Some(root) = std::env::var_os(HOLD) else { return };
    let _lock = Profile::open_in(root.as_ref(), "t").unwrap().lock().unwrap();
    println!("\nkilit alındı");
    std::thread::sleep(std::time::Duration::from_secs(120));
}

#[test]
fn a_profile_belongs_to_one_process_until_it_ends() {
    let root = std::env::temp_dir().join(format!("guide-lock-{}", uuid::Uuid::new_v4()));
    let p = Profile::open_in(&root, "t").unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "holder", "--nocapture"])
        .env(HOLD, &root)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .any(|l| l.unwrap() == "kilit alındı");
    assert!(ready);
    assert!(matches!(p.lock(), Err(ClientError::ProfileInUse)));
    let refused = guide(&root, &["inbox"]);
    assert_eq!(refused["error"]["code"], "PROFILE_IN_USE");
    // Another profile is not affected.
    drop(Profile::open_in(&root, "diger").unwrap().lock().unwrap());
    // `kill` gives the holder no chance to clean up.
    child.kill().unwrap();
    child.wait().unwrap();
    let held = p.lock().unwrap();
    assert!(matches!(p.lock(), Err(ClientError::ProfileInUse)));
    drop(held);
    // Free again: the command gets past the lock (and finds an empty profile).
    let free = guide(&root, &["inbox"]);
    assert_ne!(free["error"]["code"], "PROFILE_IN_USE");
    std::fs::remove_dir_all(&root).unwrap();
}
