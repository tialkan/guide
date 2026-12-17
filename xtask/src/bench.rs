//! `cargo xtask bench --profile smoke|pi-full|soak`.
//! smoke: real release `guide-edge` + two `guide` CLI clients, one 10 MB file over three paths
//! (P2P loopback, TCP relay with GUIDE_P2P=off, STORE with the recipient offline), one repetition.
//! The route recorded is the one the client reported, with source/output SHA-256.
//! pi-full / soak are not runnable on this machine: an evidence file and the rerun command are
//! written, never synthetic numbers.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::dev::{Edge, alive, stop_pid};
use crate::util::*;

const SIZE: usize = 10_000_000;

pub fn run(args: &[String]) -> R<()> {
    if args.len() >= 2 && args[0] == "--profile" && args[1] == "remote" {
        return remote(&args[2..]);
    }
    let profile = match args {
        [f, p] if f == "--profile" => p.as_str(),
        _ => return fail(2, "kullanım: cargo xtask bench --profile smoke|pi-full|soak|remote ..."),
    };
    match profile {
        "smoke" => smoke(),
        "pi-full" | "soak" => not_runnable(profile),
        _ => fail(2, format!("bilinmeyen profil: {profile}")),
    }
}

fn run_dir(profile: &str) -> R<(String, PathBuf)> {
    let id = format!("{}-bench-{profile}-{}", utc("+%Y%m%dT%H%M%SZ"), std::process::id());
    let d = root().join("artifacts/runs").join(&id);
    std::fs::create_dir_all(&d).ctx("run dir")?;
    Ok((id, d))
}

fn is_pi5() -> bool {
    std::fs::read_to_string("/proc/device-tree/model").is_ok_and(|m| m.contains("Raspberry Pi 5"))
}

/// `cargo xtask bench --profile remote --edge URL --ca CA --clients DIR --pi user@host --cells ... --reps N [--users ...]`
/// Uzak (gerçek Pi) edge: yük bu makineden, `tests/field` sürücüsünün `field bench` alt komutuyla
/// (çok profilli sanal kullanıcılar, tek süreç); örnekleyici edge makinesinde ssh ile 1 sn aralıkla
/// (edge süreci CPU/RSS, sistem CPU/RAM, disk, wlan0 RX/TX, vcgencmd sıcaklık/kısıtlama, nft
/// tcp/8443 sayaçları — `inet guide_field` tablosu önceden kurulmuş olmalı). Çıktı: runs.csv,
/// transfers.csv, probes.csv, samples_raw.csv, summary.json; ortam ve rapor bu fonksiyonda yazılır.
fn remote(args: &[String]) -> R<()> {
    let (id, d) = run_dir("remote")?;
    let mut c = cargo();
    c.args(["build", "--release", "-q", "-p", "guide-field", "--bin", "field"]);
    crate::util::run(c)?;
    let bin = target_dir().join("release/field");
    let mut cmd = Command::new(&bin);
    cmd.arg("bench").args(args).arg("--out").arg(&d);
    let started = now_rfc3339();
    let st = cmd.status().ctx("field bench")?;
    let pi = args
        .iter()
        .position(|a| a == "--pi")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_default();
    let host = |c: &str| probe("ssh", &[&pi, c]).unwrap_or_default().trim().to_owned();
    let env = json!({"runId": id, "startedAt": started, "endedAt": now_rfc3339(), "command": format!("cargo xtask bench --profile remote {}", args.join(" ")),
        "edgeHost": {"model": host("tr -d '\\0' < /proc/device-tree/model"), "mem": host("grep MemTotal /proc/meminfo"), "os": host("grep PRETTY_NAME /etc/os-release"), "kernel": host("uname -srm"),
            "net": host("ip -br a | tr '\\n' ';'"), "storage": host("findmnt -no SOURCE,FSTYPE /var/lib/guide; losetup -a | tr '\\n' ';'"), "edgeSha256": host("sha256sum /opt/guide/current/bin/guide-edge")},
        "clientMachine": {"os": probe("sw_vers", &["-productVersion"]), "cpu": probe("sysctl", &["-n", "machdep.cpu.brand_string"]), "fieldSha256": sha256_file(&bin).ok()},
        "label": "sanal kullanıcı, tek istemci makinesi", "energy": {"value": null, "reason": "harici güç ölçer yok"}, "treeDigest": tree_digest()?.0});
    write(&d.join("environment.json"), serde_json::to_string_pretty(&env).unwrap())?;
    println!("bench remote: artifacts/runs/{id}/ (çıkış {st})");
    if st.success() {
        Ok(())
    } else {
        fail(1, "field bench başarısız")
    }
}

fn not_runnable(profile: &str) -> R<()> {
    let (id, d) = run_dir(profile)?;
    let reason = if is_pi5() {
        format!("{profile} iş yükü (A8 bench) bu depoda henüz tanımlı değil; Pi 5 algılandı ama ölçüm sürücüsü yok")
    } else {
        format!(
            "{profile} hedef donanım ister (Raspberry Pi 5 8 GB + NVMe, LAN üzerinde iki gerçek istemci{}); bu makine: {}",
            if profile == "soak" { ", ≥ 24 saat" } else { "" },
            probe("uname", &["-srm"]).unwrap_or_default()
        )
    };
    let rerun = format!(
        "cargo xtask bench --profile {profile}   # Pi 5 üzerinde, paket: dist/guide-edge_{}_arm64.tar.gz",
        version()
    );
    let summary = json!({"runId": id, "profile": profile, "status": "ÇALIŞTIRILAMADI", "reason": reason, "rerun": rerun,
        "treeDigest": tree_digest()?.0, "at": now_rfc3339(), "data": null, "energy": {"value": null, "reason": "ölçüm yapılmadı"}});
    write(&d.join("summary.json"), serde_json::to_string_pretty(&summary).unwrap())?;
    write(
        &d.join("report.md"),
        format!(
            "# bench {profile} — ÇALIŞTIRILAMADI\n\nKoşu: `{id}`\n\nSebep: {reason}\n\nSahte veya tahmini veri üretilmedi.\n\nTekrar: `{rerun}`\n"
        ),
    )?;
    println!("bench {profile}: ÇALIŞTIRILAMADI — {reason}\nkanıt: artifacts/runs/{id}/summary.json\ntekrar: {rerun}");
    fail(5, format!("bench {profile} çalıştırılamadı (kanıt yazıldı)"))
}

// ---------------------------------------------------------------- sampler

struct Sampler {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn system_sample() -> (Option<u64>, Option<u64>, Option<f64>, Option<u64>) {
    if cfg!(target_os = "macos") {
        let net = probe("netstat", &["-ib", "-I", "lo0"]).unwrap_or_default();
        let (mut ib, mut ob) = (None, None);
        if let Some(l) = net.lines().find(|l| l.starts_with("lo0") && l.contains("<Link#")) {
            let f: Vec<&str> = l.split_whitespace().collect();
            // Address may be empty for lo0: count from the end (… Ibytes Opkts Oerrs Obytes Coll).
            let n = f.len();
            ib = n.checked_sub(5).and_then(|i| f.get(i)).and_then(|v| v.parse().ok());
            ob = n.checked_sub(2).and_then(|i| f.get(i)).and_then(|v| v.parse().ok());
        }
        let io = probe("iostat", &["-d", "-I", "-c", "1"]).unwrap_or_default();
        let mb: Option<f64> = io.lines().last().map(|l| {
            l.split_whitespace()
                .collect::<Vec<_>>()
                .chunks(3)
                .filter_map(|c| c.get(2)?.parse::<f64>().ok())
                .sum()
        });
        let vm = probe("vm_stat", &[]).unwrap_or_default();
        let free = vm
            .lines()
            .find(|l| l.starts_with("Pages free"))
            .and_then(|l| l.split(':').nth(1)?.trim().trim_end_matches('.').parse().ok());
        (ib, ob, mb, free)
    } else {
        let net = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let lo = net.lines().find(|l| l.trim_start().starts_with("lo:")).map(|l| {
            l.split(':')
                .nth(1)
                .unwrap_or("")
                .split_whitespace()
                .map(|v| v.parse::<u64>().unwrap_or(0))
                .collect::<Vec<_>>()
        });
        let disk = std::fs::read_to_string("/proc/diskstats").unwrap_or_default();
        let sectors: u64 = disk
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let n = f.get(2)?;
                if n.starts_with("loop") || n.starts_with("ram") {
                    return None;
                }
                Some(f.get(5)?.parse::<u64>().ok()? + f.get(9)?.parse::<u64>().ok()?)
            })
            .sum();
        let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let free = mem
            .lines()
            .find(|l| l.starts_with("MemAvailable"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse().ok());
        (
            lo.as_ref().and_then(|v| v.first().copied()),
            lo.as_ref().and_then(|v| v.get(8).copied()),
            Some(sectors as f64 * 512.0 / 1e6),
            free,
        )
    }
}

impl Sampler {
    fn start(path: PathBuf, pids: Arc<Mutex<Vec<(String, u32)>>>) -> R<Self> {
        let mut f = File::create(&path).ctx("samples.csv")?;
        writeln!(
            f,
            "t_ms,kind,name,pid,cpu_pct,rss_kb,lo_rx_bytes,lo_tx_bytes,disk_mb_cumulative,mem_free_pages_or_kb"
        )
        .ctx("csv")?;
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let t0 = Instant::now();
        let handle = std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                let t = t0.elapsed().as_millis();
                let list: Vec<(String, u32)> = pids
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(_, p)| alive(*p))
                    .cloned()
                    .collect();
                for (name, pid) in list {
                    if let Some(o) = probe("ps", &["-o", "pcpu=,rss=", "-p", &pid.to_string()]) {
                        let v: Vec<&str> = o.split_whitespace().collect();
                        if v.len() >= 2 {
                            let _ = writeln!(f, "{t},process,{name},{pid},{},{},,,,", v[0], v[1]);
                        }
                    }
                }
                let (ib, ob, mb, free) = system_sample();
                let o = |x: Option<u64>| x.map(|v| v.to_string()).unwrap_or_default();
                let _ = writeln!(
                    f,
                    "{t},system,host,,,,{},{},{},{}",
                    o(ib),
                    o(ob),
                    mb.map(|v| format!("{v:.2}")).unwrap_or_default(),
                    o(free)
                );
                let _ = f.flush();
                let next = t0.elapsed().as_millis() + 1000 - (t0.elapsed().as_millis() % 1000);
                while t0.elapsed().as_millis() < next && !s2.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    fn finish(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------- clients

struct Client {
    bin: PathBuf,
    dir: PathBuf,
    profile: String,
}

impl Client {
    fn cmd(&self, p2p: bool) -> Command {
        let mut c = Command::new(&self.bin);
        c.env("GUIDE_PROFILE_DIR", &self.dir)
            .args(["--json", "--profile", &self.profile]);
        if !p2p {
            c.env("GUIDE_P2P", "off");
        }
        c
    }

    fn run(&self, args: &[&str], stdin: Option<&str>, p2p: bool) -> R<(String, Duration)> {
        let mut c = self.cmd(p2p);
        c.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let t = Instant::now();
        let mut ch = c.spawn().ctx("guide")?;
        if let Some(s) = stdin {
            ch.stdin
                .as_mut()
                .unwrap()
                .write_all(format!("{s}\n").as_bytes())
                .ctx("stdin")?;
        }
        drop(ch.stdin.take());
        let out = ch.wait_with_output().ctx("guide")?;
        let el = t.elapsed();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            return fail(
                1,
                format!(
                    "guide {} → {}: {} {}",
                    args.join(" "),
                    out.status,
                    text.trim(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            );
        }
        Ok((text, el))
    }

    fn delete_keychain_items(&self) -> usize {
        let mut n = 0;
        if cfg!(target_os = "macos") {
            while n < 50
                && Command::new("security")
                    .args(["delete-generic-password", "-s", &format!("GUIDE/{}", self.profile)])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            {
                n += 1;
            }
        }
        n
    }
}

fn last_json(text: &str) -> Value {
    text.lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l).ok())
        .unwrap_or(Value::Null)
}

struct Row {
    path: &'static str,
    route: String,
    state: String,
    send_ms: u128,
    recv_ms: Option<u128>,
    total_ms: u128,
    src: String,
    dst: String,
}

fn wait_file(path: &Path, size: u64, secs: u64) -> bool {
    let d = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < d {
        if std::fs::metadata(path).is_ok_and(|m| m.len() == size) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn wait_receipt(log: &Path, id: &str, secs: u64) -> bool {
    let d = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < d {
        if std::fs::read_to_string(log).is_ok_and(|t| t.lines().any(|l| l.contains("receiptSent") && l.contains(id))) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn smoke() -> R<()> {
    need_tool("curl", "curl gerekli")?;
    let (id, out) = run_dir("smoke")?;
    let started = now_rfc3339();
    let tree = tree_digest()?;
    println!("bench smoke: {id}");
    disk_guard("bench smoke")?;
    for (p, b) in [("guide", "guide-edge"), ("guide-client", "guide")] {
        let mut c = cargo();
        c.args(["build", "--release", "-q", "-p", p, "--bin", b]);
        crate::util::run(c)?;
    }
    let bin_dir = target_dir().join("release");
    let work = std::env::temp_dir().join(format!("guide-bench-{id}"));
    std::fs::create_dir_all(&work).ctx("work")?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .ctx("port")?
        .local_addr()
        .ctx("port")?
        .port();
    let edge = Edge {
        bin: bin_dir.join("guide-edge"),
        base: work.clone(),
        listen: format!("127.0.0.1:{port}"),
        app_key: format!("base64:{}", random_b64(32)),
        min_free_percent: "1".into(),
    };
    let pids: Arc<Mutex<Vec<(String, u32)>>> = Arc::new(Mutex::new(vec![]));
    let sampler = Sampler::start(out.join("samples.csv"), pids.clone())?;
    let tag = format!("bench{}", std::process::id());
    let clients: Vec<Client> = ["alice", "bob"]
        .iter()
        .map(|u| Client {
            bin: bin_dir.join("guide"),
            dir: work.join("clients"),
            profile: format!("{tag}-{u}"),
        })
        .collect();
    let mut edge_pid = 0;
    let mut watch_pid: Option<u32> = None;
    let mut rows: Vec<Row> = vec![];
    let result = (|| -> R<()> {
        edge.pki_and_migrate()?;
        let admin_pw = random_b64(18);
        edge.exec(
            &[
                "admin:create",
                "--username",
                "admin",
                "--cert",
                &edge.admin_cert().display().to_string(),
            ],
            Some(&admin_pw),
        )?;
        edge_pid = edge.spawn_serve(&work.join("edge.log"))?;
        pids.lock().unwrap().push(("guide-edge".into(), edge_pid));
        edge.wait_ready(edge_pid, 60)?;
        let token = edge.login(&admin_pw)?;
        for (u, c) in ["alice", "bob"].iter().zip(&clients) {
            let pw = random_b64(18);
            let uid = edge.create_user(&token, u, &pw)?;
            let code = edge.enrollment_code(&token, &uid)?;
            c.run(
                &[
                    "init",
                    "--edge",
                    &edge.url(),
                    "--ca",
                    &edge.ca_cert().display().to_string(),
                ],
                None,
                true,
            )?;
            let (t, _) = c.run(
                &[
                    "enroll",
                    "--code",
                    &code,
                    "--user",
                    u,
                    "--device-name",
                    &format!("{u}-bench"),
                ],
                Some(&pw),
                true,
            )?;
            let v = last_json(&t);
            edge.approve(
                &token,
                v["result"]["deviceId"].as_str().unwrap_or_default(),
                v["deviceFingerprint"].as_str().unwrap_or_default(),
            )?;
            c.run(&["enroll", "--wait", "--timeout", "60"], None, true)?;
            c.run(&["login", "--user", u], Some(&pw), true)?;
        }
        let (alice, bob) = (&clients[0], &clients[1]);
        let src = work.join("payload-10mb.bin");
        let mut data = vec![0u8; SIZE];
        File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut data))
            .ctx("urandom")?;
        write(&src, &data)?;
        let src_sha = sha256_file(&src)?;
        let mut first = true;
        for (path, p2p) in [("P2P", true), ("TCP", false)] {
            let inbox = work.join(format!("in-{path}"));
            std::fs::create_dir_all(&inbox).ctx("inbox")?;
            let log = work.join(format!("watch-{path}.jsonl"));
            let mut w = bob.cmd(p2p);
            w.args(["watch", "--auto-accept", "--dir"])
                .arg(&inbox)
                .stdin(Stdio::null());
            // Progress events go to stderr, results to stdout: keep both, line by line.
            let lf = File::create(&log).ctx("log")?;
            w.stdout(lf.try_clone().ctx("log")?).stderr(lf);
            let ch = w.spawn().ctx("watch")?;
            watch_pid = Some(ch.id());
            pids.lock().unwrap().push((format!("guide-watch-{path}"), ch.id()));
            std::thread::sleep(Duration::from_secs(2));
            let mut args = vec!["send", "--to", "bob"];
            if first {
                args.push("--trust");
                first = false;
            }
            let s = src.display().to_string();
            args.push(&s);
            let t0 = Instant::now();
            let (t, send) = alice.run(&args, None, p2p)?;
            let tr = last_json(&t)["transfer"].clone();
            let tid = tr["transferId"].as_str().unwrap_or_default().to_owned();
            let dst = inbox.join("payload-10mb.bin");
            let ok = wait_file(&dst, SIZE as u64, 120) && wait_receipt(&log, &tid, 60);
            let total = t0.elapsed();
            let route = std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .rev()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .find(|v| v["transferId"] == tid.as_str() && v["route"].is_string())
                .map(|v| v["route"].as_str().unwrap().to_owned())
                .unwrap_or_else(|| tr["route"].as_str().unwrap_or("?").to_owned());
            stop_pid(ch.id(), 10)?;
            watch_pid = None;
            let (st, _) = bob.run(&["status", &tid], None, p2p)?;
            let state = last_json(&st)["transfer"]["state"].as_str().unwrap_or("?").to_owned();
            rows.push(Row {
                path,
                route,
                state,
                send_ms: send.as_millis(),
                recv_ms: None,
                total_ms: total.as_millis(),
                src: src_sha.clone(),
                dst: if ok { sha256_file(&dst)? } else { String::new() },
            });
        }
        // STORE: recipient offline while the sender uploads; then the recipient receives.
        let t0 = Instant::now();
        let s = src.display().to_string();
        let (t, send) = alice.run(&["send", "--to", "bob", &s], None, true)?;
        let tid = last_json(&t)["transfer"]["transferId"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let inbox = work.join("in-STORE");
        std::fs::create_dir_all(&inbox).ctx("inbox")?;
        let (rt, recv) = bob.run(&["receive", &tid, "--dir", &inbox.display().to_string()], None, true)?;
        let total = t0.elapsed();
        let dst = last_json(&rt)["path"]
            .as_str()
            .map(PathBuf::from)
            .unwrap_or_else(|| inbox.join("payload-10mb.bin"));
        let (st, _) = bob.run(&["status", &tid], None, true)?;
        let tv = last_json(&st)["transfer"].clone();
        rows.push(Row {
            path: "STORE",
            route: tv["route"].as_str().unwrap_or("?").into(),
            state: tv["state"].as_str().unwrap_or("?").into(),
            send_ms: send.as_millis(),
            recv_ms: Some(recv.as_millis()),
            total_ms: total.as_millis(),
            src: src_sha.clone(),
            dst: sha256_file(&dst).unwrap_or_default(),
        });
        Ok(())
    })();

    if let Some(p) = watch_pid {
        let _ = stop_pid(p, 10);
    }
    let stop = if edge_pid != 0 {
        stop_pid(edge_pid, 30)?
    } else {
        "başlamadı".into()
    };
    sampler.finish();
    let keychain: usize = clients.iter().map(|c| c.delete_keychain_items()).sum();
    let edge_log_tail = std::fs::read_to_string(work.join("edge.log"))
        .unwrap_or_default()
        .lines()
        .rev()
        .take(20)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    let keep = std::env::var_os("GUIDE_BENCH_KEEP").is_some();
    if keep {
        eprintln!("GUIDE_BENCH_KEEP: çalışma dizini korunuyor: {}", work.display());
    } else {
        let _ = std::fs::remove_dir_all(&work);
    }

    let ended = now_rfc3339();
    let env = json!({
        "os": probe("sw_vers", &["-productVersion"]).map(|v| format!("macOS {v}")).or_else(|| std::fs::read_to_string("/etc/os-release").ok().and_then(|t| t.lines().find(|l| l.starts_with("PRETTY_NAME=")).map(|l| l[12..].trim_matches('"').to_owned()))),
        "kernel": probe("uname", &["-srm"]),
        "cpu": probe("sysctl", &["-n", "machdep.cpu.brand_string"]).or_else(|| std::fs::read_to_string("/proc/device-tree/model").ok()),
        "cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "memBytes": probe("sysctl", &["-n", "hw.memsize"]).and_then(|m| m.parse::<u64>().ok()),
        "rustc": probe("rustc", &["-V"]),
        "binaries": {"guide-edge": sha256_file(&bin_dir.join("guide-edge")).ok(), "guide": sha256_file(&bin_dir.join("guide")).ok(), "profile": "release"},
        "network": "loopback / aynı makine (iki istemci süreci, tek edge süreci); gerçek LAN değil",
        "treeDigest": tree.0, "treeFiles": tree.1,
        "energy": {"value": null, "reason": if cfg!(target_os = "macos") { "macOS'ta enerji ölçümü powermetrics (root) gerektirir; harici ölçer yok" } else { "harici güç ölçer bağlı değil" }},
        "sampling": {"intervalMs": 1000, "process": "ps -o pcpu=,rss=", "system": if cfg!(target_os = "macos") { "netstat -ib -I lo0, iostat -d -I, vm_stat" } else { "/proc/net/dev, /proc/diskstats, /proc/meminfo" }},
    });
    write(
        &out.join("environment.json"),
        serde_json::to_string_pretty(&env).unwrap(),
    )?;
    let mut runs = File::create(out.join("runs.csv")).ctx("runs.csv")?;
    writeln!(
        runs,
        "run_id,profile,started_at,ended_at,repetition,result,edge_stop,keychain_items_removed"
    )
    .ctx("csv")?;
    let status = match &result {
        Ok(()) if rows.len() == 3 && rows.iter().all(|r| r.src == r.dst && r.state == "DELIVERED") => "GEÇTİ",
        _ => "BAŞARISIZ",
    };
    writeln!(runs, "{id},smoke,{started},{ended},1,{status},{stop},{keychain}").ctx("csv")?;
    let mut tf = File::create(out.join("transfers.csv")).ctx("transfers.csv")?;
    writeln!(tf, "run_id,repetition,path,route_reported,state,size_bytes,send_ms,receive_ms,total_ms,throughput_mbit_s,sha256_source,sha256_output,equal").ctx("csv")?;
    let mut paths = json!({});
    {
        for r in &rows {
            let mbit = SIZE as f64 * 8.0 / 1e6 / (r.total_ms.max(1) as f64 / 1000.0);
            writeln!(
                tf,
                "{id},1,{},{},{},{SIZE},{},{},{},{mbit:.1},{},{},{}",
                r.path,
                r.route,
                r.state,
                r.send_ms,
                r.recv_ms.map(|v| v.to_string()).unwrap_or_default(),
                r.total_ms,
                r.src,
                r.dst,
                r.src == r.dst
            )
            .ctx("csv")?;
            paths[r.path] = json!({"routeReported": r.route, "state": r.state, "totalMs": r.total_ms, "sendMs": r.send_ms, "receiveMs": r.recv_ms, "throughputMbitS": (mbit * 10.0).round() / 10.0, "sha256Equal": r.src == r.dst});
        }
    }
    let err = result.as_ref().err().map(|f| f.msg.clone());
    let summary = json!({"runId": id, "profile": "smoke", "status": status, "startedAt": started, "endedAt": ended, "sizeBytes": SIZE, "repetitions": 1,
        "paths": paths, "error": err, "treeDigest": tree.0, "energy": {"value": null, "reason": env["energy"]["reason"]},
        "limits": "tek tekrar, aynı makine loopback; istatistiksel çıkarım için yetersiz (H1–H4 için pi-full gerekir)"});
    write(
        &out.join("summary.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )?;
    let mut md = format!(
        "# bench smoke — {status}\n\nKoşu `{id}` · {started} → {ended}\n\nKomut: `cargo xtask bench --profile smoke` · ağaç özeti `{}`\n\n| Yol | Bildirilen rota | Durum | Gönderim ms | Alım ms | Toplam ms | Mbit/s | SHA-256 eşit |\n|---|---|---|---|---|---|---|---|\n",
        tree.0
    );
    {
        for r in &rows {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {:.1} | {} |\n",
                r.path,
                r.route,
                r.state,
                r.send_ms,
                r.recv_ms.map(|v| v.to_string()).unwrap_or("—".into()),
                r.total_ms,
                SIZE as f64 * 8.0 / 1e6 / (r.total_ms.max(1) as f64 / 1000.0),
                r.src == r.dst
            ));
        }
    }
    if let Some(e) = &err {
        md.push_str(&format!(
            "\n**Hata:** {e}\n\nedge log son satırlar:\n```\n{edge_log_tail}\n```\n"
        ));
    }
    md.push_str(&format!("\nÖrnekler: `samples.csv` (1 sn; süreç CPU/RSS, loopback bayt, disk MB, boş bellek). Enerji: null — {}.\n\nSınırlar: tek tekrar, 10 MB, aynı makinede loopback (P2P adayları yerel arayüz); TCP yolu GUIDE_P2P=off ile zorlandı; STORE alıcı çevrimdışıyken yükleme + sonra alma. Toplam süre P2P/TCP için gönderim başlangıcından alıcının makbuzuna, STORE için gönderim + alım komutlarıdır.\n", env["energy"]["reason"].as_str().unwrap_or("")));
    write(&out.join("report.md"), md)?;
    println!(
        "bench smoke {status}: artifacts/runs/{id}/ (runs.csv, transfers.csv, samples.csv, environment.json, summary.json, report.md)"
    );
    println!("{}", serde_json::to_string_pretty(&summary["paths"]).unwrap());
    match result {
        Ok(_) if status == "GEÇTİ" => Ok(()),
        Ok(_) => fail(1, "bench smoke: rota/özet doğrulaması başarısız (transfers.csv)"),
        Err(f) => Err(f),
    }
}
