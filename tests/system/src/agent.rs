//! Separate client processes (`acceptance agent ...`), so a sender/recipient can really be
//! closed and started again. Output protocol: `PROGRESS <debug>` lines, then one
//! `RESULT <json>` or `ERROR <text>` line.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use guide_client::{Progress, TrustDecision};
use serde_json::{Value, json};

use crate::{Ctx, R, member};

fn arg(args: &[String], name: &str) -> R<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .ok_or_else(|| format!("{name} eksik"))
}

/// Entry for `acceptance agent <op> ...` (runs inside the child process).
pub async fn main(args: &[String]) -> i32 {
    let r = run(args).await;
    let mut o = std::io::stdout().lock();
    let code = match r {
        Ok(v) => {
            let _ = writeln!(o, "RESULT {v}");
            0
        }
        Err(e) => {
            let _ = writeln!(o, "ERROR {e}");
            1
        }
    };
    let _ = o.flush();
    code
}

async fn run(args: &[String]) -> R<Value> {
    let op = args.first().cloned().unwrap_or_default();
    let clients = PathBuf::from(arg(args, "--clients")?);
    let profile = arg(args, "--profile")?;
    let g = member::open(&clients, &profile, None)
        .await?
        .with_progress(Arc::new(|p: &Progress| {
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, "PROGRESS {p:?}");
            let _ = o.flush();
        }));
    // T04/T05B: built-in WebRTC with loopback candidates (same-host test only, docs/desktop/p2p.md).
    let g = if args.iter().any(|a| a == "--p2p-loopback") {
        g.with_p2p(guide_client::p2p::P2pConfig {
            allow_loopback: true,
            ..Default::default()
        })
    } else {
        g
    };
    match op.as_str() {
        "send" => {
            let to = g.resolve_recipient(&arg(args, "--to")?).await.ctx("alıcı")?;
            let v = g
                .send_file(
                    &to,
                    TrustDecision {
                        accept_new: true,
                        accept_changed: false,
                    },
                    Path::new(&arg(args, "--file")?),
                )
                .await
                .ctx("send")?;
            Ok(json!({"transferId": v.transfer_id, "state": v.state.as_str(), "pid": std::process::id()}))
        }
        "receive" => {
            let id = arg(args, "--id")?.parse().ctx("id")?;
            let o = g.receive(id, Path::new(&arg(args, "--dest")?)).await.ctx("receive")?;
            Ok(
                json!({"transferId": o.transfer_id, "path": o.path, "receiptSent": o.receipt_sent, "status": o.status, "pid": std::process::id()}),
            )
        }
        "watch" => {
            let dest = PathBuf::from(arg(args, "--dest")?);
            g.watch(Some(&dest)).await.ctx("watch")?;
            Ok(json!({"watch": "ended"}))
        }
        _ => Err(format!("bilinmeyen agent işlemi {op}")),
    }
}

pub struct AgentOut {
    pub lines: Vec<String>,
    pub result: R<Value>,
    pub exit: Option<i32>,
}

/// Run an agent to completion.
pub fn run_agent(exe: &Path, args: &[&str], timeout: Duration) -> R<AgentOut> {
    let mut ch = spawn(exe, args)?;
    let out = ch.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(l);
        }
    });
    let deadline = Instant::now() + timeout;
    let mut lines = vec![];
    loop {
        while let Ok(l) = rx.try_recv() {
            lines.push(l);
        }
        if let Ok(Some(st)) = ch.try_wait() {
            std::thread::sleep(Duration::from_millis(50));
            while let Ok(l) = rx.try_recv() {
                lines.push(l);
            }
            let result = parse(&lines);
            return Ok(AgentOut {
                lines,
                result,
                exit: st.code(),
            });
        }
        if Instant::now() > deadline {
            let _ = ch.kill();
            let _ = ch.wait();
            return Ok(AgentOut {
                lines,
                result: Err("agent zaman aşımı".into()),
                exit: None,
            });
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn spawn(exe: &Path, args: &[&str]) -> R<Child> {
    Command::new(exe)
        .arg("agent")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .ctx("agent")
}

pub fn parse(lines: &[String]) -> R<Value> {
    for l in lines.iter().rev() {
        if let Some(j) = l.strip_prefix("RESULT ") {
            return serde_json::from_str(j).ctx("RESULT");
        }
        if let Some(e) = l.strip_prefix("ERROR ") {
            return Err(e.to_owned());
        }
    }
    Err("agent sonuç yazmadı".into())
}

/// A long-running agent (watch) with a background line reader.
pub struct Running {
    pub child: Child,
    rx: std::sync::mpsc::Receiver<String>,
    pub lines: Vec<String>,
}

impl Running {
    pub fn start(exe: &Path, args: &[&str]) -> R<Self> {
        let mut child = spawn(exe, args)?;
        let out = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        Ok(Self {
            child,
            rx,
            lines: vec![],
        })
    }
    pub fn pump(&mut self) {
        while let Ok(l) = self.rx.try_recv() {
            self.lines.push(l);
        }
    }
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.pump();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
