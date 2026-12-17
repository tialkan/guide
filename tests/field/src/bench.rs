//! `field bench`: H2/H3 load against a remote edge. All clients are virtual users in THIS
//! process (one client machine); the edge is remote. A persistent ssh session runs a 1 s
//! sampler on the edge host; edge bytes come from nft named counters (tcp/8443 in/out).
//!
//! field bench --edge URL --ca CA --clients D --out DIR --pi user@host
//!             --cells 10000000:1:TCP,10000000:10:P2P,... --reps 5 --warmup 1 --users bu01..bu50
//!             [--probe bprobe]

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
    let cells: Vec<Cell> = arg(args, "--cells")?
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
    writeln!(rf, "cell,size_bytes,sessions,path,repetition,warmup,t_start_ms,t_end_ms,wall_ms,edge_in_bytes,edge_out_bytes,edge_total_bytes,transfers,ok,failed,route_mismatch,probe_n,probe_errors").ctx("csv")?;
    let mut pf = std::fs::File::create(out.join("probes.csv")).ctx("probes.csv")?;
    writeln!(pf, "cell,repetition,t_ms,latency_ms,ok").ctx("csv")?;
    let mut skipped = vec![];

    for (ci, cell) in cells.iter().enumerate() {
        let label = format!("{}B-{}u-{}", cell.size, cell.sessions, cell.path);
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
            // Control-API probe (separate virtual user): GET /transfers inbox every 500 ms.
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let probe = {
                let (stop, clients, pu) = (stop.clone(), clients.clone(), probe_user.clone());
                tokio::spawn(async move {
                    let g = open(&clients, &pu).await.ok();
                    let mut v = vec![];
                    while let Some(g) = &g {
                        if stop.load(std::sync::atomic::Ordering::Relaxed) {
                            break;
                        }
                        let t = Instant::now();
                        let ok = g.inbox().await.is_ok();
                        v.push((now_ms(), t.elapsed().as_secs_f64() * 1000.0, ok));
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    v
                })
            };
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
                let limit = Instant::now() + Duration::from_secs(60 + cell.size / 1_000_000 * 6 * pairs as u64);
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
            let probes = probe.await.unwrap_or_default();
            for w in &watches {
                w.abort();
            }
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
            for d in &dests {
                let _ = std::fs::remove_dir_all(d);
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let (in1, out1) = nft_bytes(&pi)?;
            let t1 = now_ms();
            let perr = probes.iter().filter(|p| !p.2).count();
            for (t, ms, okp) in &probes {
                writeln!(pf, "{label},{rep},{t},{ms:.2},{okp}").ctx("csv")?;
            }
            let (din, dout) = (in1 - in0, out1 - out0);
            writeln!(
                rf,
                "{label},{},{},{},{rep},{is_warm},{t0},{t1},{},{din},{dout},{},{pairs},{ok},{failed},{mism},{},{perr}",
                cell.size,
                cell.sessions,
                cell.path,
                started.elapsed().as_millis(),
                din + dout,
                probes.len()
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

/// summary.json from the raw CSVs (repetition = independent unit; warm-up excluded,
/// failures included in counts).
pub fn summarize(out: &Path) -> R<()> {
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
            "control_api_ms": stats(pr), "edge_cpu_pct_of_4_cores": stats(cpu), "edge_rss_kib": stats(rss), "system_cpu_pct": stats(sys), "temp_c": stats(temp), "throttled_nonzero_samples": thr,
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
                h2.push(json!({"condition": base, "p2pEdgeBytesMedian": pm, "tcpEdgeBytesMedian": tm, "h2Percent": h, "sameSuccessfulSet": all_ok}));
            }
        }
    }
    let skipped = std::fs::read_to_string(out.join("skipped_cells.txt")).unwrap_or_default();
    let summary = json!({"generatedAt": now_rfc3339(), "cells": per_cell, "h2": h2, "skippedCells": skipped.lines().collect::<Vec<_>>(),
        "energy": {"value": null, "reason": "harici güç ölçer/UPS/I²C güç verisi yok; adaptör gücünden veya CPU yüzdesinden türetilmedi"},
        "notes": ["sanal kullanıcı, tek istemci makinesi (Mac): tüm istemciler aynı süreçte çok profil", "P2P hücrelerinde iki uç da Mac'te: P2P baytları Mac içinde kalır; P2P için yalnız edge baytı anlamlı, aktarım hızı değil", "edge baytı = nft tcp/8443 giriş+çıkış (IP başlığı dahil), tekrar penceresi: ilk okuma → son okuma (+1,5 sn)", "CPU: edge süreci Δ(utime+stime)/CLK_TCK/Δt, 4 çekirdeğe normalize (%100 = tüm Pi)"]});
    std::fs::write(
        out.join("summary.json"),
        serde_json::to_string_pretty(&summary).unwrap(),
    )
    .ctx("summary")?;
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
