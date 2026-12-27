//! `acceptance compat`: the published v0.1.1 binaries against this source, through the `guide` CLI
//! on both sides (the only client interface a published package has). One story, so sessions,
//! profiles, trust and the database are carried from version to version:
//! old edge + old clients, new client on the old edge, a v0.1.1 profile opened by the new client,
//! the database upgraded to the new edge with old clients still on it, and the old edge back on the
//! upgraded database. Every reader must see every message exactly once at every step.
//!
//! The CLI keeps its keys in the operating system's store: run it where that store is disposable
//! (.github/workflows/uyum.yml unlocks an empty Secret Service).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::admin::Admin;
use crate::edge::{Edge, edge_binary};
use crate::util::{random_secret, sha256_file, write_synthetic};
use crate::{Ctx, R};

struct Client {
    bin: PathBuf,
    profiles: PathBuf,
    name: String,
    device: String,
}

/// One JSON object per output line.
fn json_lines(out: &str) -> Vec<Value> {
    out.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn text_at<'a>(v: &'a Value, path: &str) -> R<&'a str> {
    v.pointer(path)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("yanıtta {path} yok: {v}"))
}

impl Client {
    fn run(&self, args: &[&str], stdin: &str) -> R<(bool, Vec<Value>, String)> {
        let mut child = Command::new(&self.bin)
            .args(["--profile", &self.name, "--json"])
            .args(args)
            .env("GUIDE_PROFILE_DIR", &self.profiles)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .ctx("guide")?;
        let mut input = child.stdin.take().unwrap();
        // A command that does not read its input may already have closed it.
        let _ = writeln!(input, "{stdin}");
        drop(input);
        let out = child.wait_with_output().ctx("guide")?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let detail = format!("{text}{}", String::from_utf8_lossy(&out.stderr));
        Ok((out.status.success(), json_lines(&text), detail))
    }

    fn ok(&self, args: &[&str], stdin: &str) -> R<Value> {
        let (ok, lines, detail) = self.run(args, stdin)?;
        match lines.into_iter().next() {
            Some(v) if ok => Ok(v),
            _ => Err(format!("{}: guide {} başarısız: {detail}", self.name, args.join(" "))),
        }
    }

    async fn enroll(bin: &Path, profiles: &Path, edge: &Edge, admin: &Admin, name: &str) -> R<(Self, String)> {
        let mut c = Self {
            bin: bin.to_path_buf(),
            profiles: profiles.to_path_buf(),
            name: name.into(),
            device: String::new(),
        };
        let password = random_secret();
        let user = admin.create_user(name, &password).await?;
        let code = admin.enrollment_code(&user).await?;
        let ca = edge.ca_cert().display().to_string();
        c.ok(&["init", "--edge", &edge.url(), "--ca", &ca], "")?;
        let device_name = format!("{name}-cihaz");
        let v = c.ok(
            &["enroll", "--code", &code, "--user", name, "--device-name", &device_name],
            &password,
        )?;
        c.device = text_at(&v, "/result/deviceId")?.to_owned();
        admin.approve(&c.device).await?;
        c.ok(&["enroll", "--wait", "--timeout", "60"], "")?;
        c.ok(&["login", "--user", name], &password)?;
        Ok((c, user))
    }

    /// Returns whether the client asked to confirm fingerprints first.
    fn say(&self, conv: &str, text: &str) -> R<bool> {
        let (ok, lines, detail) = self.run(&["chat", "send", conv, text], "")?;
        if ok {
            return Ok(false);
        }
        let asked = lines.first().filter(|v| v["error"]["code"] == "TRUST_REQUIRED");
        let Some(devices) = asked.and_then(|v| v["error"]["devices"].as_array()) else {
            return Err(format!("{}: mesaj gitmedi: {detail}", self.name));
        };
        let mut args = vec!["chat".to_owned(), "send".into(), conv.into(), text.into()];
        for d in devices {
            args.push("--trust".into());
            args.push(format!("{}={}", text_at(d, "/deviceId")?, text_at(d, "/fingerprint")?));
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.ok(&args, "").map(|_| true)
    }

    fn read(&self, conv: &str) -> R<Vec<String>> {
        let v = self.ok(&["chat", "read", conv], "")?;
        v["messages"]
            .as_array()
            .ok_or_else(|| format!("messages yok: {v}"))?
            .iter()
            .map(|m| text_at(m, "/text").map(str::to_owned))
            .collect()
    }
}

/// A direct conversation and every text sent in it.
struct Talk {
    id: String,
    sent: Vec<String>,
}

/// Texts missing from `got` and texts that are in it more often than they were sent.
fn difference(sent: &[String], got: &[String]) -> (Vec<String>, Vec<String>) {
    let mut extra = got.to_vec();
    let mut missing = vec![];
    for s in sent {
        match extra.iter().position(|g| g == s) {
            Some(i) => {
                extra.remove(i);
            }
            None => missing.push(s.clone()),
        }
    }
    (missing, extra)
}

impl Talk {
    fn open(a: &Client, b: &Client) -> R<Self> {
        let v = a.ok(&["chat", "new", "--with", &b.name], "")?;
        Ok(Self {
            id: text_at(&v, "/conversation/conversationId")?.to_owned(),
            sent: vec![],
        })
    }

    /// Both sides hold everything sent so far, each message once.
    fn check(&self, readers: [&Client; 2]) -> R<()> {
        for c in readers {
            let (missing, extra) = difference(&self.sent, &c.read(&self.id)?);
            if !missing.is_empty() || !extra.is_empty() {
                return Err(format!("{}: kayıp {missing:?}, çift ya da yabancı {extra:?}", c.name));
            }
        }
        Ok(())
    }

    /// One message each way; returns whether `a` had to confirm a fingerprint.
    fn exchange(&mut self, a: &Client, b: &Client) -> R<bool> {
        let mut asked = false;
        for (i, from) in [a, b].into_iter().enumerate() {
            let text = format!("{} iletisi {} ışığı", from.name, self.sent.len());
            let trust = from.say(&self.id, &text)?;
            asked |= i == 0 && trust;
            self.sent.push(text);
        }
        self.check([a, b])?;
        Ok(asked)
    }
}

fn file(from: &Client, to: &Client, dir: &Path, seed: u64) -> R<()> {
    let name = format!("rapor-{seed}.bin");
    let (src, dest) = (dir.join(&name), dir.join(format!("alinan-{seed}")));
    write_synthetic(&src, seed, 5_000_000)?;
    std::fs::create_dir_all(&dest).ctx("hedef")?;
    let v = from.ok(&["send", "--to", &to.device, "--trust", &src.display().to_string()], "")?;
    let id = text_at(&v, "/transfer/transferId")?;
    let v = to.ok(&["receive", id, "--dir", &dest.display().to_string()], "")?;
    if v["receiptSent"] != true || sha256_file(&src)? != sha256_file(&dest.join(&name))? {
        return Err(format!(
            "{} → {}: dosya bozuk ya da makbuz gitmedi: {v}",
            from.name, to.name
        ));
    }
    Ok(())
}

async fn swap(edge: &mut Edge, bin: &Path, migrate: bool) -> R<()> {
    edge.stop()?;
    edge.bin = bin.to_path_buf();
    if migrate {
        let (code, out) = edge.command(&["migrate", "--force"], None)?;
        if code != 0 {
            return Err(format!("göç başarısız: {out}"));
        }
    }
    edge.start().await
}

async fn story(root: &Path, old_edge: &Path, old_client: &Path, new_client: &Path) -> R<()> {
    let files = root.join("dosyalar");
    let profiles = root.join("profiller");
    std::fs::create_dir_all(&files).ctx("dizin")?;
    let new_edge = edge_binary()?;
    let mut edge = Edge::with_binary(&root.join("edge"), old_edge.to_path_buf())?;
    edge.extra_env.push(("GUIDE_MIN_FREE_PERCENT".into(), "1".into()));
    edge.setup()?;
    edge.start().await?;
    let admin = Admin::login(&edge).await?;

    println!("1. v0.1.1 sunucusu, v0.1.1 istemcileri");
    let (mut alice, _) = Client::enroll(old_client, &profiles, &edge, &admin, "alice").await?;
    let (bob, _) = Client::enroll(old_client, &profiles, &edge, &admin, "bob").await?;
    let mut ab = Talk::open(&alice, &bob)?;
    ab.exchange(&alice, &bob)?;
    file(&alice, &bob, &files, 1)?;

    println!("2. v0.1.1 sunucusu, yeni istemci");
    let (carol, _) = Client::enroll(new_client, &profiles, &edge, &admin, "carol").await?;
    let mut cb = Talk::open(&carol, &bob)?;
    cb.exchange(&carol, &bob)?;
    file(&carol, &bob, &files, 2)?;
    file(&bob, &carol, &files, 3)?;

    println!("3. v0.1.1 profili yeni istemciyle açılır");
    alice.bin = new_client.to_path_buf();
    ab.check([&alice, &bob])?;
    if ab.exchange(&alice, &bob)? {
        return Err("yeni istemci, v0.1.1'de onaylanan parmak izini yeniden sordu".into());
    }
    file(&bob, &alice, &files, 4)?;

    println!("4. v0.1.1 veritabanı yeni sunucuda, v0.1.1 istemcisi bağlı");
    swap(&mut edge, &new_edge, true).await?;
    let admin = Admin::login(&edge).await?;
    ab.exchange(&alice, &bob)?;
    cb.exchange(&carol, &bob)?;
    file(&carol, &bob, &files, 5)?;
    let (dave, _) = Client::enroll(old_client, &profiles, &edge, &admin, "dave").await?;
    let mut db = Talk::open(&dave, &bob)?;
    db.exchange(&dave, &bob)?;
    file(&bob, &dave, &files, 6)?;

    println!("5. v0.1.1 sunucusu yeni şemada");
    swap(&mut edge, old_edge, false).await?;
    ab.exchange(&alice, &bob)?;
    db.exchange(&dave, &bob)?;
    cb.check([&carol, &bob])
}

pub async fn main(args: &[String]) -> i32 {
    let path = |name: &str| {
        let value = args.iter().position(|a| a == name).and_then(|i| args.get(i + 1));
        value.map(PathBuf::from).and_then(|p| p.canonicalize().ok())
    };
    let (Some(old_edge), Some(old_client), Some(new_client)) =
        (path("--old-edge"), path("--old-client"), path("--new-client"))
    else {
        eprintln!("kullanım: acceptance compat --old-edge <guide-edge> --old-client <guide> --new-client <guide>");
        return 2;
    };
    let root = std::env::temp_dir().join(format!("guide-uyum-{}", std::process::id()));
    match story(&root, &old_edge, &old_client, &new_client).await {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(&root);
            println!("uyum: GEÇTİ (kayıp 0, çift 0)");
            0
        }
        Err(e) => {
            let log = std::fs::read_to_string(root.join("edge/edge.log")).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(30).collect();
            eprintln!("uyum: BAŞARISIZ: {e}\n--- edge.log");
            tail.iter().rev().for_each(|l| eprintln!("{l}"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_and_repeated_messages_are_told_apart() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(difference(&v(&["a", "b"]), &v(&["b", "a"])), (vec![], vec![]));
        assert_eq!(difference(&v(&["a", "b"]), &v(&["a"])), (v(&["b"]), vec![]));
        assert_eq!(difference(&v(&["a"]), &v(&["a", "a", "c"])), (vec![], v(&["a", "c"])));
    }
}
