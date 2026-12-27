//! `field bench`: H2/H3 load against a remote edge. All clients are virtual users in THIS
//! process (one client machine); the edge is remote. A persistent ssh session runs a 1 s
//! sampler on the edge host; edge bytes come from nft named counters (tcp/8443 in/out).
//!
//! field bench --edge URL --ca CA --clients D --out DIR --pi user@host
//!             --cells 10000000:1:TCP,10000000:10:P2P,... --reps 5 --warmup 1 --users bu01..bu50
//!             [--probe bprobe] [--probe-secs 30] [--seed N]
//! field summarize --run DIR [--out FILE]   summary of recorded CSVs; never writes into DIR
//! field soak-memory --run DIR              edge RSS per uninterrupted process (soak samples.csv)
//!
//! Cells run in a random order; seed and order go to order.json before the first transfer. In
//! every repetition the control API is probed for --probe-secs under load: during the measured
//! set and, if that ends early, during extra transfers that run after its edge byte window.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use guide_client::{Guide, Progress};
use guide_contracts::{Route, TransferState};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Ctx, R, TRUST, arg, now_ms, now_rfc3339, open, opt, sha256_file, write_synthetic};

pub const SAMPLER: &str = r#"
set -u
CLK=$(getconf CLK_TCK)
echo "t_ms,edge_pid,edge_ticks,edge_rss_kb,cpu_total_jiffies,cpu_idle_jiffies,mem_total_kb,mem_avail_kb,disk_rd_sectors,disk_wr_sectors,wlan0_rx_bytes,wlan0_tx_bytes,temp_c,throttled,nft_edge_in_bytes,nft_edge_out_bytes,clk_tck"
while true; do
  t=$(date +%s%3N)
  pid=$(systemctl show -p MainPID --value guide-edge)
  if [ "$pid" != "0" ] && [ -r /proc/$pid/stat ]; then
    ticks=$(awk '{print $14+$15}' /proc/$pid/stat); rss=$(awk '/VmRSS/{print $2}' /proc/$pid/status)
  else ticks=; rss=; fi
  read -r _ u n s i w q sq st _ < /proc/stat; tot=$((u+n+s+i+w+q+sq+st)); idle=$((i+w))
  mt=$(awk '/MemTotal/{print $2}' /proc/meminfo); ma=$(awk '/MemAvailable/{print $2}' /proc/meminfo)
  dk=$(awk '$3=="mmcblk0"{print $6","$10}' /proc/diskstats)
  nw=$(awk -F'[: ]+' '/wlan0:/{print $3","$11}' /proc/net/dev)
  tc=$(vcgencmd measure_temp | sed 's/temp=//;s/.C//'); th=$(vcgencmd get_throttled | sed 's/throttled=//')
  ni=$(sudo -n nft list counter inet guide_field edge_in 2>/dev/null | awk '/bytes/{for(k=1;k<=NF;k++) if($k=="bytes") print $(k+1)}')
  no=$(sudo -n nft list counter inet guide_field edge_out 2>/dev/null | awk '/bytes/{for(k=1;k<=NF;k++) if($k=="bytes") print $(k+1)}')
  echo "$t,$pid,$ticks,$rss,$tot,$idle,$mt,$ma,$dk,$nw,$tc,$th,$ni,$no,$CLK"
  sleep 1
done
"#;

pub fn nft_bytes(pi: &str) -> R<(u64, u64)> {
    let o = Command::new("ssh")
        .args([pi, "for c in edge_in edge_out; do sudo -n nft list counter inet guide_field $c | awk '/bytes/{for(k=1;k<=NF;k++) if($k==\"bytes\") print $(k+1)}'; done"])
        .output()
        .ctx("ssh nft")?;
    let s = String::from_utf8_lossy(&o.stdout);
    let v: Vec<u64> = s.split_whitespace().filter_map(|x| x.parse().ok()).collect();
    if v.len() != 2 {
        return Err(format!(
            "nft sayaç okunamadı: {s:?} {}",
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    Ok((v[0], v[1]))
}

#[derive(Clone)]
struct Cell {
    size: u64,
    sessions: usize,
    path: String,
}

impl Cell {
    fn label(&self) -> String {
        format!("{}B-{}u-{}", self.size, self.sessions, self.path)
    }
}

/// Fisher-Yates with splitmix64: the same seed always gives the same order.
fn shuffle<T>(v: &mut [T], seed: u64) {
    let mut s = seed;
    for i in (1..v.len()).rev() {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        v.swap(i, (z % (i as u64 + 1)) as usize);
    }
}

#[derive(Default)]
struct Events {
    receipt: HashMap<Uuid, u128>,
    published: HashMap<Uuid, PathBuf>,
    fallback: HashMap<Uuid, String>,
}

fn sink(ev: Arc<Mutex<Events>>) -> guide_client::ProgressSink {
    Arc::new(move |p: &Progress| {
        let mut e = ev.lock().unwrap();
        match p {
            Progress::ReceiptSent { transfer_id } => {
                e.receipt.insert(*transfer_id, now_ms());
            }
            Progress::Published { transfer_id, path } => {
                e.published.insert(*transfer_id, path.clone());
            }
            Progress::RouteFallback { transfer_id, reason } => {
                e.fallback.insert(*transfer_id, format!("{reason:?}"));
            }
            _ => {}
        }
    })
}

async fn guide_for(clients: &Path, name: &str, p2p: bool, ev: &Arc<Mutex<Events>>) -> R<Guide> {
    let g = open(clients, name).await?.with_progress(sink(ev.clone()));
    Ok(if p2p {
        g.with_p2p(guide_client::p2p::P2pConfig::default())
    } else {
        g
    })
}

type Probe = (u128, f64, bool);

/// GET /transfers inbox every 500 ms for `window` or until `stop`; returns the samples and the
/// time actually spent probing.
async fn probe(
    clients: PathBuf,
    user: String,
    stop: Arc<std::sync::atomic::AtomicBool>,
    window: Duration,
) -> (Vec<Probe>, Duration) {
    let mut v = vec![];
    let Ok(g) = open(&clients, &user).await else {
        return (v, Duration::ZERO);
    };
    let t0 = Instant::now();
    while t0.elapsed() < window && !stop.load(std::sync::atomic::Ordering::Relaxed) {
        let t = Instant::now();
        let ok = g.inbox().await.is_ok();
        v.push((now_ms(), t.elapsed().as_secs_f64() * 1000.0, ok));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    (v, t0.elapsed())
}

struct Pair {
    clients: PathBuf,
    sender: String,
    recipient: String,
    device: Uuid,
    src: PathBuf,
    dest: PathBuf,
    path: String,
}

/// Repeats the cell's transfer on one pair until `until`; the last one is finished, not cut.
/// Returns (delivered, failed).
async fn keep_loaded(p: Pair, ev: Arc<Mutex<Events>>, until: Instant, receipt_limit: Duration) -> (usize, usize) {
    let (mut ok, mut failed) = (0, 0);
    let ready = async {
        let g = guide_for(&p.clients, &p.sender, p.path == "P2P", &ev).await?;
        let to = g
            .resolve_recipient(&p.device.to_string())
            .await
            .map_err(|e| e.to_string())?;
        let rg = guide_for(&p.clients, &p.recipient, false, &ev).await?;
        R::Ok((g, to, rg))
    };
    let Ok((g, to, rg)) = ready.await else {
        return (0, 1);
    };
    while Instant::now() < until {
        let file = match g.send_file(&to, TRUST, &p.src).await {
            Ok(v) if p.path == "STORE" => rg.receive(v.transfer_id, &p.dest).await.ok().map(|o| o.path),
            Ok(v) => {
                let limit = Instant::now() + receipt_limit;
                loop {
                    let done = {
                        let mut e = ev.lock().unwrap();
                        let got = e.receipt.contains_key(&v.transfer_id);
                        got.then(|| e.published.remove(&v.transfer_id))
                    };
                    if let Some(file) = done {
                        break file;
                    }
                    if Instant::now() > limit {
                        break None;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            Err(_) => None,
        };
        match file {
            Some(f) => {
                ok += 1;
                let _ = std::fs::remove_file(f);
            }
            None => {
                failed += 1;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    (ok, failed)
}

fn pct(v: &mut [f64], p: f64) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((p / 100.0) * (v.len() as f64 - 1.0)).round() as usize;
    Some(v[idx.min(v.len() - 1)])
}

fn stats(mut v: Vec<f64>) -> Value {
    let n = v.len();
    if n == 0 {
        return json!({"n": 0});
    }
    let mean = v.iter().sum::<f64>() / n as f64;
    let sd = if n > 1 {
        (v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n as f64 - 1.0)).sqrt()
    } else {
        0.0
    };
    // t(0.975) for df = 1..=9; CI only from >= 5 independent repetitions.
    let t = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262];
    let ci = if n >= 5 {
        let h = t[(n - 2).min(8)] * sd / (n as f64).sqrt();
        json!([mean - h, mean + h])
    } else {
        Value::Null
    };
    json!({"n": n, "median": pct(&mut v, 50.0), "p95": pct(&mut v, 95.0), "worst": v.iter().cloned().fold(f64::MIN, f64::max), "best": v.iter().cloned().fold(f64::MAX, f64::min), "mean": mean, "ci95_mean": ci})
}

pub async fn run(args: &[String]) -> R<()> {
    let clients = PathBuf::from(arg(args, "--clients")?);
    let out = PathBuf::from(arg(args, "--out")?);
    let pi = arg(args, "--pi")?;
    let reps: usize = arg(args, "--reps")?.parse().ctx("--reps")?;
    let warmup: usize = opt(args, "--warmup").unwrap_or("1".into()).parse().ctx("--warmup")?;
    let users: Vec<String> = arg(args, "--users")?.split(',').map(str::to_owned).collect();
    let probe_user = opt(args, "--probe").unwrap_or("bprobe".into());
    let deadline_total = opt(args, "--budget-secs")
        .and_then(|s| s.parse::<u64>().ok())
        .map(|s| Instant::now() + Duration::from_secs(s));
    let probe_window = Duration::from_secs(
        opt(args, "--probe-secs")
            .unwrap_or("30".into())
            .parse()
            .ctx("--probe-secs")?,
    );
    let seed: u64 = match opt(args, "--seed") {
        Some(s) => s.parse().ctx("--seed")?,
        None => now_ms() as u64,
    };
    let mut cells: Vec<Cell> = arg(args, "--cells")?
        .split(',')
        .map(|c| {
            let f: Vec<&str> = c.split(':').collect();
            Cell {
                size: f[0].parse().unwrap(),
                sessions: f[1].parse().unwrap(),
                path: f[2].to_owned(),
            }
        })
        .collect();
    std::fs::create_dir_all(&out).ctx("out")?;
    let requested: Vec<String> = cells.iter().map(Cell::label).collect();
    shuffle(&mut cells, seed);
    let order: Vec<String> = cells.iter().map(Cell::label).collect();
    let plan = json!({"at": now_rfc3339(), "seed": seed, "requested": requested, "order": order, "probeSecs": probe_window.as_secs()});
    std::fs::write(out.join("order.json"), serde_json::to_string_pretty(&plan).unwrap()).ctx("order.json")?;
    let work = out.join("work");
    std::fs::create_dir_all(work.join("src")).ctx("work")?;

    // Device ids for every virtual user.
    let mut dev: HashMap<String, Uuid> = HashMap::new();
    for u in users.iter().chain(std::iter::once(&probe_user)) {
        let mut g = open(&clients, u).await?;
        let me = g.whoami().await.ctx(u)?;
        dev.insert(u.clone(), me.device_id.ok_or("cihaz yok")?);
    }

    // Sampler on the edge host (one persistent ssh session).
    let mut sampler = Command::new("ssh")
        .args([&pi, "bash", "-s"])
        .stdin(Stdio::piped())
        .stdout(std::fs::File::create(out.join("samples_raw.csv")).ctx("samples")?)
        .stderr(Stdio::null())
        .spawn()
        .ctx("ssh sampler")?;
    sampler
        .stdin
        .as_mut()
        .unwrap()
        .write_all(SAMPLER.as_bytes())
        .ctx("sampler")?;
    drop(sampler.stdin.take());

    let mut tf = std::fs::File::create(out.join("transfers.csv")).ctx("transfers.csv")?;
    writeln!(tf, "cell,size_bytes,sessions,path,repetition,warmup,pair,sender,recipient,transfer_id,route_reported,state,fallback,t_start_ms,send_ms,deliver_ms,receive_ms,sha256_source,sha256_output,equal,error").ctx("csv")?;
    let mut rf = std::fs::File::create(out.join("runs.csv")).ctx("runs.csv")?;
    writeln!(rf, "cell,size_bytes,sessions,path,repetition,warmup,t_start_ms,t_end_ms,wall_ms,edge_in_bytes,edge_out_bytes,edge_total_bytes,transfers,ok,failed,route_mismatch,probe_n,probe_errors,probe_ms,load_transfers,load_failed").ctx("csv")?;
    let mut pf = std::fs::File::create(out.join("probes.csv")).ctx("probes.csv")?;
    writeln!(pf, "cell,repetition,t_ms,latency_ms,ok,phase").ctx("csv")?;
    let mut skipped = vec![];

    for (ci, cell) in cells.iter().enumerate() {
        let label = cell.label();
        if deadline_total.is_some_and(|d| Instant::now() > d) {
            skipped.push(label);
            continue;
        }
        let src = work.join("src").join(format!("src-{}.bin", cell.size));
        if !src.exists() {
            write_synthetic(&src, cell.size, cell.size)?;
        }
        let src_sha = sha256_file(&src)?;
        let pairs = if cell.sessions <= 1 { 1 } else { cell.sessions / 2 };
        eprintln!("== hücre {label}: {pairs} çift");
        for rep in 0..(warmup + reps) {
            let is_warm = rep < warmup;
            let ev = Arc::new(Mutex::new(Events::default()));
            let p2p = cell.path == "P2P";
            let (in0, out0) = nft_bytes(&pi)?;
            let t0 = now_ms();
            let started = Instant::now();
            // Recipients online (P2P/TCP) through `watch`; STORE: recipients offline.
            let mut watches = vec![];
            let mut dests = vec![];
            for i in 0..pairs {
                let d = work.join(format!("in-{ci}-{rep}-{i}"));
                std::fs::create_dir_all(&d).ctx("dest")?;
                dests.push(d.clone());
                if cell.path != "STORE" {
                    let g = guide_for(&clients, &users[2 * i + 1], p2p, &ev).await?;
                    watches.push(tokio::spawn(async move {
                        g.watch(Some(&d)).await.map_err(|e| e.to_string())
                    }));
                }
            }
            if !watches.is_empty() {
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            // Control-API probe (separate virtual user).
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let probing = tokio::spawn(probe(clients.clone(), probe_user.clone(), stop.clone(), probe_window));
            let mut sends = vec![];
            for i in 0..pairs {
                let (c, s, r, src, ev) = (
                    clients.clone(),
                    users[2 * i].clone(),
                    dev[&users[2 * i + 1]],
                    src.clone(),
                    ev.clone(),
                );
                sends.push(tokio::spawn(async move {
                    let g = guide_for(&c, &s, p2p, &ev).await?;
                    let to = g.resolve_recipient(&r.to_string()).await.map_err(|e| e.to_string())?;
                    let ts = now_ms();
                    let t = Instant::now();
                    let v = g.send_file(&to, TRUST, &src).await.map_err(|e| e.to_string())?;
                    R::Ok((ts, t.elapsed().as_millis(), v, g))
                }));
            }
            let mut results = vec![];
            for h in sends {
                results.push(h.await.map_err(|e| e.to_string()).and_then(|r| r));
            }
            let receipt_limit = Duration::from_secs(60 + cell.size / 1_000_000 * 6 * pairs as u64);
            // Wait for delivery (receipt) where recipients are online.
            let mut recv_ms: HashMap<Uuid, (u128, Option<PathBuf>)> = HashMap::new();
            if cell.path == "STORE" {
                let mut hs = vec![];
                for (i, r) in results.iter().enumerate() {
                    if let Ok((_, _, v, _)) = r {
                        let (c, u, d, id) = (
                            clients.clone(),
                            users[2 * i + 1].clone(),
                            dests[i].clone(),
                            v.transfer_id,
                        );
                        let ev = ev.clone();
                        hs.push(tokio::spawn(async move {
                            let g = guide_for(&c, &u, false, &ev).await?;
                            let t = Instant::now();
                            let o = g.receive(id, &d).await.map_err(|e| e.to_string())?;
                            R::Ok((id, t.elapsed().as_millis(), o.path))
                        }));
                    }
                }
                for h in hs {
                    if let Ok(Ok((id, ms, p))) = h.await {
                        recv_ms.insert(id, (ms, Some(p)));
                    }
                }
            } else {
                let limit = Instant::now() + receipt_limit;
                loop {
                    let done = results
                        .iter()
                        .filter_map(|r| r.as_ref().ok())
                        .all(|(_, _, v, _)| ev.lock().unwrap().receipt.contains_key(&v.transfer_id));
                    if done || Instant::now() > limit {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let (probes, probed) = probing.await.unwrap_or_default();
            // Final states from the edge (sender's view).
            let (mut ok, mut failed, mut mism) = (0, 0, 0);
            for (i, r) in results.into_iter().enumerate() {
                match r {
                    Ok((ts, send_ms, v, g)) => {
                        let st = g
                            .status(v.transfer_id)
                            .await
                            .map(|t| (t.state, t.route))
                            .unwrap_or((v.state, v.route));
                        let e = ev.lock().unwrap();
                        let deliver = e.receipt.get(&v.transfer_id).map(|t| t.saturating_sub(ts));
                        let (rms, path) = recv_ms
                            .get(&v.transfer_id)
                            .cloned()
                            .map(|(a, b)| (Some(a), b))
                            .unwrap_or((None, e.published.get(&v.transfer_id).cloned()));
                        let out_sha = path.as_ref().and_then(|p| sha256_file(p).ok()).unwrap_or_default();
                        let want = match cell.path.as_str() {
                            "P2P" => Route::P2p,
                            "TCP" => Route::Tcp,
                            _ => Route::Store,
                        };
                        let good = st.0 == TransferState::Delivered && out_sha == src_sha;
                        if good {
                            ok += 1
                        } else {
                            failed += 1
                        }
                        if st.1 != want {
                            mism += 1
                        }
                        writeln!(tf, "{label},{},{},{},{rep},{is_warm},{i},{},{},{},{:?},{},{},{ts},{send_ms},{},{},{src_sha},{out_sha},{},", cell.size, cell.sessions, cell.path, users[2 * i], users[2 * i + 1], v.transfer_id, st.1, st.0.as_str(), e.fallback.get(&v.transfer_id).cloned().unwrap_or_default(), deliver.map(|d| d.to_string()).unwrap_or_default(), rms.map(|d| d.to_string()).unwrap_or_default(), out_sha == src_sha).ctx("csv")?;
                    }
                    Err(err) => {
                        failed += 1;
                        writeln!(
                            tf,
                            "{label},{},{},{},{rep},{is_warm},{i},{},{},,,,,,,,,{src_sha},,false,{}",
                            cell.size,
                            cell.sessions,
                            cell.path,
                            users[2 * i],
                            users[2 * i + 1],
                            err.replace([',', '\n'], ";")
                        )
                        .ctx("csv")?;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let (in1, out1) = nft_bytes(&pi)?;
            let t1 = now_ms();
            let wall_ms = started.elapsed().as_millis();
            // A short set leaves probe time over: spend it under the same load, outside the byte window.
            let left = probe_window.saturating_sub(probed);
            let (mut more, mut probed_more, mut load_ok, mut load_failed) = (vec![], Duration::ZERO, 0, 0);
            if !left.is_zero() {
                let until = Instant::now() + left;
                let load: Vec<_> = (0..pairs)
                    .map(|i| {
                        let p = Pair {
                            clients: clients.clone(),
                            sender: users[2 * i].clone(),
                            recipient: users[2 * i + 1].clone(),
                            device: dev[&users[2 * i + 1]],
                            src: src.clone(),
                            dest: dests[i].clone(),
                            path: cell.path.clone(),
                        };
                        tokio::spawn(keep_loaded(p, ev.clone(), until, receipt_limit))
                    })
                    .collect();
                let run_on = Arc::new(std::sync::atomic::AtomicBool::new(false));
                (more, probed_more) = probe(clients.clone(), probe_user.clone(), run_on, left).await;
                for h in load {
                    let (o, f) = h.await.unwrap_or((0, 1));
                    load_ok += o;
                    load_failed += f;
                }
                // The tail of the load must not reach the next repetition's byte window.
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
            for w in &watches {
                w.abort();
            }
            for d in &dests {
                let _ = std::fs::remove_dir_all(d);
            }
            let perr = probes.iter().chain(&more).filter(|p| !p.2).count();
            for (phase, list) in [("SET", &probes), ("LOAD", &more)] {
                for (t, ms, okp) in list {
                    writeln!(pf, "{label},{rep},{t},{ms:.2},{okp},{phase}").ctx("csv")?;
                }
            }
            let (din, dout) = (in1 - in0, out1 - out0);
            writeln!(
                rf,
                "{label},{},{},{},{rep},{is_warm},{t0},{t1},{},{din},{dout},{},{pairs},{ok},{failed},{mism},{},{perr},{},{load_ok},{load_failed}",
                cell.size,
                cell.sessions,
                cell.path,
                wall_ms,
                din + dout,
                probes.len() + more.len(),
                (probed + probed_more).as_millis()
            )
            .ctx("csv")?;
            let _ = (tf.flush(), rf.flush(), pf.flush());
            eprintln!(
                "   tekrar {rep}{}: ok={ok} hata={failed} rota-uyumsuz={mism} edge={} B {:.1}s",
                if is_warm { " (ısınma)" } else { "" },
                din + dout,
                started.elapsed().as_secs_f64()
            );
        }
    }
    let _ = sampler.kill();
    let _ = sampler.wait();
    std::fs::write(out.join("skipped_cells.txt"), skipped.join("\n")).ctx("skipped")?;
    let _ = std::fs::remove_dir_all(&work);
    summarize(&out)?;
    println!(
        "RESULT {}",
        json!({"out": out, "skipped": skipped, "at": now_rfc3339()})
    );
    Ok(())
}

fn csv(path: &Path) -> Vec<HashMap<String, String>> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return vec![],
    };
    let mut lines = std::io::BufReader::new(f).lines().map_while(Result::ok);
    let Some(h) = lines.next() else { return vec![] };
    let h: Vec<String> = h.split(',').map(str::to_owned).collect();
    lines
        .map(|l| h.iter().cloned().zip(l.split(',').map(str::to_owned)).collect())
        .collect()
}

/// Total edge reduction (%) when only `share` of the bytes goes peer to peer and the rest crosses
/// the edge like the TCP baseline; `h2` is the reduction measured when P2P works.
fn total_reduction(share: f64, h2: f64) -> f64 {
    share * h2
}

/// Places a measured P2P/TCP pair in a workload. Edge bytes of the P2P cell already contain its
/// fallbacks, so `total` is the workload value and total / share the value when P2P works.
fn workload_reduction(transfers: &[&HashMap<String, String>], total: f64) -> Value {
    let bytes = |only_p2p: bool| -> f64 {
        transfers
            .iter()
            .filter(|r| r["state"] == "DELIVERED" && (!only_p2p || r["route_reported"] == "P2p"))
            .filter_map(|r| r["size_bytes"].parse::<f64>().ok())
            .sum()
    };
    let share = bytes(true) / bytes(false);
    if share.is_nan() || share <= 0.0 {
        return json!({"p2pByteShare": 0.0, "totalPercent": total});
    }
    let when_p2p = total / share;
    let at: Vec<Value> = [0.9, 0.7, 0.5]
        .iter()
        .map(|s| json!({"p2pByteShare": s, "totalPercent": total_reduction(*s, when_p2p)}))
        .collect();
    json!({"p2pByteShare": share, "totalPercent": total, "percentWhenP2p": when_p2p, "p2pByteShareNeededFor80": 80.0 / when_p2p, "calculatedAt": at})
}

/// summary.json from the raw CSVs (repetition = independent unit; warm-up excluded,
/// failures included in counts).
pub fn summarize(out: &Path) -> R<()> {
    std::fs::write(
        out.join("summary.json"),
        serde_json::to_string_pretty(&summary(out)?).unwrap(),
    )
    .ctx("summary")
}

/// `field summarize`: the recorded run stays as it is, the result goes to stdout or `--out`.
pub fn summarize_recorded(args: &[String]) -> R<()> {
    let run = PathBuf::from(arg(args, "--run")?);
    let s = serde_json::to_string_pretty(&summary(&run)?).unwrap();
    match opt(args, "--out") {
        None => println!("{s}"),
        Some(o) => {
            let o = PathBuf::from(o);
            if o.exists() {
                return Err(format!("{} var, üzerine yazılmaz", o.display()));
            }
            std::fs::write(o, s).ctx("--out")?;
        }
    }
    Ok(())
}

pub fn summary(out: &Path) -> R<Value> {
    let runs: Vec<_> = csv(&out.join("runs.csv"))
        .into_iter()
        .filter(|r| r["warmup"] == "false")
        .collect();
    let trs: Vec<_> = csv(&out.join("transfers.csv"))
        .into_iter()
        .filter(|r| r["warmup"] == "false")
        .collect();
    let probes = csv(&out.join("probes.csv"));
    let samples = csv(&out.join("samples_raw.csv"));
    let f = |m: &HashMap<String, String>, k: &str| m.get(k).and_then(|v| v.parse::<f64>().ok());
    let mut cells: Vec<String> = runs.iter().map(|r| r["cell"].clone()).collect();
    cells.dedup();
    if cells.is_empty() {
        return Err(format!("{}: ölçüm tekrarı yok", out.display()));
    }
    let mut per_cell = serde_json::Map::new();
    for c in &cells {
        let rr: Vec<_> = runs.iter().filter(|r| &r["cell"] == c).collect();
        let tt: Vec<_> = trs.iter().filter(|r| &r["cell"] == c).collect();
        let edge: Vec<f64> = rr.iter().filter_map(|r| f(r, "edge_total_bytes")).collect();
        let wall: Vec<f64> = rr.iter().filter_map(|r| f(r, "wall_ms")).collect();
        let deliver: Vec<f64> = tt
            .iter()
            .filter_map(|r| f(r, "deliver_ms").or_else(|| Some(f(r, "send_ms")? + f(r, "receive_ms")?)))
            .collect();
        let size = f(rr[0], "size_bytes").unwrap_or(0.0);
        let mbit: Vec<f64> = deliver
            .iter()
            .filter(|d| **d > 0.0)
            .map(|d| size * 8.0 / 1e6 / (d / 1000.0))
            .collect();
        let reps: std::collections::HashSet<_> = rr.iter().map(|r| r["repetition"].clone()).collect();
        let pr: Vec<f64> = probes
            .iter()
            .filter(|p| &p["cell"] == c && reps.contains(&p["repetition"]) && p["ok"] == "true")
            .filter_map(|p| f(p, "latency_ms"))
            .collect();
        // One p95 per repetition: the pooled value lets long repetitions outweigh short ones.
        let per_rep: Vec<(String, usize, Option<f64>)> = rr
            .iter()
            .map(|r| {
                let mut v: Vec<f64> = probes
                    .iter()
                    .filter(|p| &p["cell"] == c && p["repetition"] == r["repetition"] && p["ok"] == "true")
                    .filter_map(|p| f(p, "latency_ms"))
                    .collect();
                (r["repetition"].clone(), v.len(), pct(&mut v, 95.0))
            })
            .collect();
        let windows: Vec<(f64, f64)> = rr
            .iter()
            .filter_map(|r| Some((f(r, "t_start_ms")?, f(r, "t_end_ms")?)))
            .collect();
        let (cpu, rss, sys, temp, thr) = sample_stats(&samples, &windows);
        let n_ok: usize = rr.iter().filter_map(|r| r["ok"].parse::<usize>().ok()).sum();
        let n_all: usize = rr.iter().filter_map(|r| r["transfers"].parse::<usize>().ok()).sum();
        let bad = tt
            .iter()
            .filter(|r| r["state"] == "DELIVERED" && r["equal"] != "true")
            .count();
        let mism: usize = rr
            .iter()
            .filter_map(|r| r["route_mismatch"].parse::<usize>().ok())
            .sum();
        let fallback = tt.iter().filter(|r| !r["fallback"].is_empty()).count();
        per_cell.insert(c.clone(), json!({
            "repetitions": rr.len(), "transfers": n_all, "delivered_sha_ok": n_ok, "success_rate": if n_all > 0 { n_ok as f64 / n_all as f64 } else { 0.0 },
            "corrupt_deliveries": bad, "route_mismatch": mism, "fallbacks": fallback,
            "edge_bytes_per_repetition": stats(edge), "wall_ms": stats(wall), "transfer_ms": stats(deliver.clone()), "throughput_mbit_s": stats(mbit),
            "control_api_ms": stats(pr),
            "control_api_p95_per_repetition": per_rep.iter().map(|(r, n, p)| json!({"repetition": r, "n": n, "p95": p})).collect::<Vec<_>>(),
            "control_api_p95_of_repetitions": stats(per_rep.iter().filter_map(|x| x.2).collect()),
            "edge_cpu_pct_of_4_cores": stats(cpu), "edge_rss_kib": stats(rss), "system_cpu_pct": stats(sys), "temp_c": stats(temp), "throttled_nonzero_samples": thr,
        }));
    }
    // H2 per (size, sessions): matched P2P vs TCP cells.
    let mut h2 = vec![];
    for c in &cells {
        if let Some(base) = c.strip_suffix("-P2P") {
            let tcp = format!("{base}-TCP");
            if let (Some(p), Some(t)) = (per_cell.get(c), per_cell.get(&tcp)) {
                let pm = p["edge_bytes_per_repetition"]["median"].as_f64();
                let tm = t["edge_bytes_per_repetition"]["median"].as_f64();
                let all_ok = p["success_rate"].as_f64() == Some(1.0)
                    && t["success_rate"].as_f64() == Some(1.0)
                    && p["route_mismatch"] == 0;
                let h = match (pm, tm) {
                    (Some(p), Some(t)) if t > 0.0 => Some(100.0 * (1.0 - p / t)),
                    _ => None,
                };
                let tt: Vec<_> = trs.iter().filter(|r| &r["cell"] == c).collect();
                h2.push(json!({"condition": base, "p2pEdgeBytesMedian": pm, "tcpEdgeBytesMedian": tm, "h2Percent": h, "sameSuccessfulSet": all_ok,
                    "workloadReduction": h.map(|h| workload_reduction(&tt, h))}));
            }
        }
    }
    let skipped = std::fs::read_to_string(out.join("skipped_cells.txt")).unwrap_or_default();
    let order: Value = std::fs::read_to_string(out.join("order.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);
    Ok(
        json!({"generatedAt": now_rfc3339(), "cellOrder": order, "cells": per_cell, "h2": h2, "skippedCells": skipped.lines().collect::<Vec<_>>(),
        "energy": {"value": null, "reason": "harici güç ölçer/UPS/I²C güç verisi yok; adaptör gücünden veya CPU yüzdesinden türetilmedi"},
        "notes": ["sanal kullanıcı, tek istemci makinesi (Mac): tüm istemciler aynı süreçte çok profil", "P2P hücrelerinde iki uç da Mac'te: P2P baytları Mac içinde kalır; P2P için yalnız edge baytı anlamlı, aktarım hızı değil", "edge baytı = nft tcp/8443 giriş+çıkış (IP başlığı dahil), tekrar penceresi: ilk okuma → son okuma (+1,5 sn)", "CPU: edge süreci Δ(utime+stime)/CLK_TCK/Δt, 4 çekirdeğe normalize (%100 = tüm Pi)"]}),
    )
}

/// Edge RSS per process life. A planned restart resets a slow leak, so the longest epoch is the
/// longest time the samples can say anything about.
fn pid_epochs(samples: &[HashMap<String, String>]) -> Value {
    let f = |m: &HashMap<String, String>, k: &str| m.get(k).and_then(|v| v.parse::<f64>().ok());
    let mut epochs: Vec<(String, Vec<(f64, f64)>)> = vec![];
    for s in samples {
        let (Some(t), Some(rss)) = (f(s, "t_ms"), f(s, "edge_rss_kb")) else {
            continue;
        };
        let pid = &s["edge_pid"];
        if epochs.last().is_none_or(|e| &e.0 != pid) {
            epochs.push((pid.clone(), vec![]));
        }
        epochs.last_mut().unwrap().1.push((t, rss / 1024.0));
    }
    let list: Vec<Value> = epochs
        .iter()
        .map(|(_, v)| {
            let (a, b) = (v[0], v[v.len() - 1]);
            json!({"n": v.len(), "minutes": (b.0 - a.0) / 60_000.0, "rssFirstMib": a.1, "rssLastMib": b.1})
        })
        .collect();
    let long: Vec<_> = epochs.iter().filter(|e| e.1.len() > 1).map(|e| &e.1).collect();
    let rises: Vec<f64> = long.iter().map(|v| v[v.len() - 1].1 - v[0].1).collect();
    json!({"samples": epochs.iter().map(|e| e.1.len()).sum::<usize>(), "epochs": epochs.len(),
        "longestSamples": epochs.iter().map(|e| e.1.len()).max(),
        "longestMinutes": list.iter().filter_map(|e| e["minutes"].as_f64()).fold(0.0, f64::max),
        "epochsOver1Sample": long.len(), "endedLower": rises.iter().filter(|r| **r < 0.0).count(),
        "endedHigher": rises.iter().filter(|r| **r > 0.0).count(), "largestRiseMib": rises.iter().cloned().fold(0.0, f64::max),
        "perEpoch": list})
}

/// `field soak-memory`
pub fn soak_memory(args: &[String]) -> R<()> {
    let samples = csv(&PathBuf::from(arg(args, "--run")?).join("samples.csv"));
    if samples.is_empty() {
        return Err("samples.csv yok ya da boş".into());
    }
    println!("{}", serde_json::to_string_pretty(&pid_epochs(&samples)).unwrap());
    Ok(())
}

type SampleStats = (Vec<f64>, Vec<f64>, Vec<f64>, Vec<f64>, usize);

fn sample_stats(s: &[HashMap<String, String>], windows: &[(f64, f64)]) -> SampleStats {
    let f = |m: &HashMap<String, String>, k: &str| m.get(k).and_then(|v| v.parse::<f64>().ok());
    let (mut cpu, mut rss, mut sys, mut temp, mut thr) = (vec![], vec![], vec![], vec![], 0);
    for w in s.windows(2) {
        let (a, b) = (&w[0], &w[1]);
        let Some(t) = f(b, "t_ms") else { continue };
        if !windows.iter().any(|(s, e)| t >= *s && t <= *e) {
            continue;
        }
        if let (Some(ta), Some(tb), Some(ka), Some(kb), Some(clk)) = (
            f(a, "t_ms"),
            f(b, "t_ms"),
            f(a, "edge_ticks"),
            f(b, "edge_ticks"),
            f(b, "clk_tck"),
        ) && tb > ta
            && kb >= ka
            && a["edge_pid"] == b["edge_pid"]
        {
            cpu.push((kb - ka) / clk / ((tb - ta) / 1000.0) / 4.0 * 100.0);
        }
        if let (Some(ta), Some(tb), Some(ia), Some(ib)) = (
            f(a, "cpu_total_jiffies"),
            f(b, "cpu_total_jiffies"),
            f(a, "cpu_idle_jiffies"),
            f(b, "cpu_idle_jiffies"),
        ) && tb > ta
        {
            sys.push(100.0 * (1.0 - (ib - ia) / (tb - ta)));
        }
        if let Some(r) = f(b, "edge_rss_kb") {
            rss.push(r)
        }
        if let Some(x) = f(b, "temp_c") {
            temp.push(x)
        }
        if b.get("throttled").is_some_and(|v| v != "0x0") {
            thr += 1
        }
    }
    (cpu, rss, sys, temp, thr)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNS: &str = "cell,size_bytes,sessions,path,repetition,warmup,t_start_ms,t_end_ms,wall_ms,edge_in_bytes,edge_out_bytes,edge_total_bytes,transfers,ok,failed,route_mismatch,probe_n,probe_errors\n";
    const TRANSFERS: &str = "cell,size_bytes,sessions,path,repetition,warmup,pair,sender,recipient,transfer_id,route_reported,state,fallback,t_start_ms,send_ms,deliver_ms,receive_ms,sha256_source,sha256_output,equal,error\n";
    const PROBES: &str = "cell,repetition,t_ms,latency_ms,ok\n";

    /// A run directory in the recorded v0.1.1 CSV format, `per_rep` transfers of 100 bytes in each
    /// repetition; `fallbacks` of the P2P ones go over TCP. Edge bytes: 2 per P2P, 200 per TCP file.
    fn fixture(name: &str, per_rep: usize, fallbacks: usize, probes: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guide-field-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (mut runs, mut trs) = (RUNS.to_owned(), TRANSFERS.to_owned());
        for path in ["P2P", "TCP"] {
            let c = format!("100B-2u-{path}");
            let fb = if path == "P2P" { fallbacks } else { per_rep };
            for rep in 0..=5 {
                let warm = rep == 0;
                // The warm-up is far off on purpose: it must not reach any result.
                let edge = if warm { 999_999 } else { (per_rep - fb) * 2 + fb * 200 };
                let mism = if path == "P2P" { fb } else { 0 };
                runs +=
                    &format!("{c},100,2,{path},{rep},{warm},0,1,1,0,{edge},{edge},{per_rep},{per_rep},0,{mism},0,0\n");
                for i in 0..per_rep {
                    let route = if i < fb { "Tcp" } else { "P2p" };
                    trs += &format!("{c},100,2,{path},{rep},{warm},{i},a,b,id,{route},DELIVERED,,0,1,2,,s,s,true,\n");
                }
            }
        }
        std::fs::write(d.join("runs.csv"), runs).unwrap();
        std::fs::write(d.join("transfers.csv"), trs).unwrap();
        std::fs::write(d.join("probes.csv"), format!("{PROBES}{probes}")).unwrap();
        d
    }

    fn near(v: &Value, want: f64) {
        let got = v.as_f64().unwrap_or_else(|| panic!("{v} sayı değil"));
        assert!((got - want).abs() < 1e-6, "{got} != {want}");
    }

    #[test]
    fn thirty_percent_fallback_lowers_the_total_not_the_p2p_value() {
        let d = fixture("fallback", 10, 3, "");
        let s = summary(&d).unwrap();
        let w = &s["h2"][0]["workloadReduction"];
        near(&w["p2pByteShare"], 0.7);
        // P2P cell: 7 x 2 + 3 x 200 = 614 bytes against 2000.
        near(&w["totalPercent"], 69.3);
        near(&w["percentWhenP2p"], 99.0);
        near(&w["p2pByteShareNeededFor80"], 80.0 / 99.0);
        assert_eq!(s["h2"][0]["sameSuccessfulSet"], false);

        let d2 = fixture("no-fallback", 10, 0, "");
        let s = summary(&d2).unwrap();
        let w = &s["h2"][0]["workloadReduction"];
        near(&w["p2pByteShare"], 1.0);
        near(&w["totalPercent"], 99.0);
        // The extrapolation agrees with what the fallback run above measured.
        near(&w["calculatedAt"][1]["p2pByteShare"], 0.7);
        near(&w["calculatedAt"][1]["totalPercent"], 69.3);
        for d in [d, d2] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn all_transfers_on_the_fallback_path_give_no_p2p_value() {
        let d = fixture("only-fallback", 2, 2, "");
        let s = summary(&d).unwrap();
        let w = &s["h2"][0]["workloadReduction"];
        near(&w["p2pByteShare"], 0.0);
        near(&w["totalPercent"], 0.0);
        assert!(w["percentWhenP2p"].is_null());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn control_api_p95_is_reported_per_repetition() {
        let mut p = String::new();
        // Repetition 1 has many fast samples, repetition 2 a few slow ones; a failed probe and the
        // warm-up do not count.
        for i in 0..100 {
            p += &format!("100B-2u-P2P,1,{i},{},true\n", i + 1);
        }
        for ms in [600, 700, 800] {
            p += &format!("100B-2u-P2P,2,0,{ms},true\n");
        }
        p += "100B-2u-P2P,2,0,9000,false\n100B-2u-P2P,0,0,9000,true\n";
        let d = fixture("probes", 1, 0, &p);
        let s = summary(&d).unwrap();
        let c = &s["cells"]["100B-2u-P2P"];
        let per = c["control_api_p95_per_repetition"].as_array().unwrap();
        assert_eq!(per.len(), 5);
        near(&per[0]["p95"], 95.0);
        near(&per[1]["p95"], 800.0);
        assert_eq!((&per[0]["n"], &per[1]["n"]), (&json!(100), &json!(3)));
        assert!(per[2]["p95"].is_null());
        assert_eq!(c["control_api_p95_of_repetitions"]["n"], 2);
        // The pooled value of earlier reports is unchanged and hides the slow repetition.
        assert_eq!(c["control_api_ms"]["n"], 103);
        near(&c["control_api_ms"]["p95"], 98.0);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_recorded_summary_is_never_overwritten() {
        let d = fixture("keep", 1, 0, "");
        let f = d.join("summary.json");
        std::fs::write(&f, "eski").unwrap();
        let a = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (run, out) = (d.to_str().unwrap(), f.to_str().unwrap());
        assert!(summarize_recorded(&a(&["--run", run, "--out", out])).is_err());
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "eski");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_seed_fixes_the_cell_order() {
        let order = |seed| {
            let mut v: Vec<u32> = (0..12).collect();
            shuffle(&mut v, seed);
            v
        };
        assert_eq!(order(20261217), order(20261217));
        assert_ne!(order(1), order(2));
        assert_ne!(order(1), (0..12).collect::<Vec<_>>());
        let mut v = order(1);
        v.sort();
        assert_eq!(v, (0..12).collect::<Vec<_>>());
        // The recorded seed must give the same order in later versions too.
        let mut v = ["a", "b", "c", "d", "e"];
        shuffle(&mut v, 42);
        assert_eq!(v, ["b", "c", "a", "e", "d"]);
    }

    #[test]
    fn a_restart_starts_a_new_memory_epoch() {
        let row = |t: u64, pid: &str, rss: u64| -> HashMap<String, String> {
            [
                ("t_ms", (t * 60_000).to_string()),
                ("edge_pid", pid.to_owned()),
                ("edge_rss_kb", (rss * 1024).to_string()),
            ]
            .map(|(k, v)| (k.to_owned(), v))
            .into()
        };
        let e = pid_epochs(&[
            row(0, "7", 50),
            row(1, "7", 55),
            row(2, "9", 60),
            row(3, "9", 45),
            row(5, "9", 40),
            row(6, "11", 50),
        ]);
        assert_eq!((&e["samples"], &e["epochs"]), (&json!(6), &json!(3)));
        near(&e["longestMinutes"], 3.0);
        assert_eq!((&e["endedLower"], &e["endedHigher"]), (&json!(1), &json!(1)));
        near(&e["largestRiseMib"], 5.0);
    }
}
