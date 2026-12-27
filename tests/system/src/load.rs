//! `acceptance load --clients 50 --seconds 120`: every client is its own device with its own
//! certificate and a socket that stays open (`watch`), and writes to its partner every few seconds.
//! Deliveries are counted from the client's own sync events, so a message that needs a restart to
//! arrive counts as lost and one that arrives twice as repeated.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use guide_client::Progress;
use uuid::Uuid;

use crate::admin::Admin;
use crate::edge::Edge;
use crate::msgcases::send_text;
use crate::{Ctx, R, member};

/// One message per client in this interval: 50 clients write 10 messages a second.
const PACE: Duration = Duration::from_secs(5);
/// How long the last messages may take to arrive.
const SETTLE: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Ledger {
    /// Message → receiving client.
    sent: HashMap<Uuid, usize>,
    /// (receiving client, message) → times announced as new.
    got: HashMap<(usize, Uuid), usize>,
    unverified: usize,
}

impl Ledger {
    /// (lost, repeated, delivered to somebody else)
    fn tally(&self) -> (usize, usize, usize) {
        let lost = self
            .sent
            .iter()
            .filter(|(id, to)| !self.got.contains_key(&(**to, **id)));
        let repeated = self.got.values().map(|n| n - 1).sum();
        let stray = self.got.keys().filter(|(to, id)| self.sent.get(id) != Some(to));
        (lost.count(), repeated, stray.count())
    }
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted
        .get((sorted.len() * p / 100).min(sorted.len().saturating_sub(1)))
        .copied()
        .unwrap_or_default()
}

async fn run(root: &std::path::Path, clients: usize, seconds: u64) -> R<()> {
    let mut edge = Edge::new(&root.join("edge"))?;
    edge.extra_env.push(("GUIDE_MIN_FREE_PERCENT".into(), "1".into()));
    edge.setup()?;
    edge.start().await?;
    let admin = Admin::login(&edge).await?;
    let dir = member::clients_root(root);
    std::fs::create_dir_all(&dir).ctx("clients")?;

    println!("{clients} cihaz kaydediliyor (dakikada 8)");
    let ledger = Arc::new(Mutex::new(Ledger::default()));
    let mut guides = vec![];
    let mut users = vec![];
    for i in 0..clients {
        // The edge allows 10 enrollment challenges a minute per address, and all clients share one.
        if i > 0 && i % 8 == 0 {
            tokio::time::sleep(Duration::from_secs(61)).await;
        }
        let name = format!("yuk{i:03}");
        let m = member::create(&mut edge, &admin, &dir, &name, &mut vec![]).await?;
        users.push(m.user_id.parse::<Uuid>().ctx("uuid")?);
        let seen = ledger.clone();
        let g = member::open(&dir, &name, None)
            .await?
            .with_progress(Arc::new(move |p: &Progress| {
                if let Progress::MessagesSynced { new, failed, .. } = p {
                    let mut l = seen.lock().unwrap();
                    l.unverified += failed;
                    for id in new {
                        *l.got.entry((i, *id)).or_default() += 1;
                    }
                }
            }));
        guides.push(Arc::new(g));
    }

    let mut watchers = tokio::task::JoinSet::new();
    for g in &guides {
        let g = g.clone();
        watchers.spawn(async move { g.watch(None).await });
    }
    let deadline = Instant::now() + SETTLE;
    while admin.dashboard().await?["onlineDevices"] != clients {
        if Instant::now() > deadline {
            return Err(format!("{clients} cihaz çevrimiçi olmadı"));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    println!("{seconds} sn mesaj yükü");
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut writers = tokio::task::JoinSet::new();
    for (i, g) in guides.iter().enumerate() {
        // Pairs (0,1), (2,3), ...
        let (g, to, ledger) = (g.clone(), i ^ 1, ledger.clone());
        let user = users[to];
        writers.spawn(async move {
            // Spread over the interval, as people do.
            tokio::time::sleep(PACE * i as u32 / clients as u32).await;
            let conv = g.create_direct(user).await.ctx("konuşma")?.conversation_id;
            let mut took = vec![];
            while Instant::now() < end {
                let start = Instant::now();
                let id = send_text(&g, conv, &format!("yük {i}")).await?;
                took.push(start.elapsed());
                ledger.lock().unwrap().sent.insert(id, to);
                tokio::time::sleep(PACE.saturating_sub(start.elapsed())).await;
            }
            R::Ok(took)
        });
    }
    let mut took = vec![];
    while let Some(r) = writers.join_next().await {
        took.extend(r.ctx("gönderen")??);
    }
    let deadline = Instant::now() + SETTLE;
    while ledger.lock().unwrap().tally().0 > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // A late second delivery would still be on its way.
    tokio::time::sleep(Duration::from_secs(3)).await;
    if let Some(r) = watchers.try_join_next() {
        return Err(format!("bir istemcinin soketi kapandı: {r:?}"));
    }
    watchers.shutdown().await;

    took.sort();
    let l = ledger.lock().unwrap();
    let (lost, repeated, stray) = l.tally();
    println!(
        "{} mesaj; gönderim p50 {:?}, p95 {:?}, en uzun {:?}; kayıp {lost}, çift {repeated}, yabancı {stray}, doğrulanamayan {}",
        l.sent.len(),
        percentile(&took, 50),
        percentile(&took, 95),
        percentile(&took, 100),
        l.unverified
    );
    if l.sent.is_empty() || lost + repeated + stray + l.unverified > 0 {
        return Err("kayıp, çift ya da doğrulanamayan mesaj var".into());
    }
    Ok(())
}

pub async fn main(args: &[String]) -> i32 {
    let number = |name: &str, default: u64| match args.iter().position(|a| a == name) {
        None => Some(default),
        Some(i) => args.get(i + 1).and_then(|v| v.parse().ok()),
    };
    let (clients, seconds) = match (number("--clients", 50), number("--seconds", 120)) {
        (Some(c), Some(s)) if c >= 2 && c % 2 == 0 => (c as usize, s),
        _ => {
            eprintln!("kullanım: acceptance load [--clients <çift sayı>] [--seconds <n>]");
            return 2;
        }
    };
    let root = std::env::temp_dir().join(format!("guide-yuk-{}", std::process::id()));
    let r = run(&root, clients, seconds).await;
    match r {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(&root);
            println!("yük: GEÇTİ");
            0
        }
        Err(e) => {
            eprintln!("yük: BAŞARISIZ: {e} (günlük: {})", root.join("edge/edge.log").display());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tally_counts_lost_repeated_and_stray_deliveries() {
        let id = Uuid::from_u128;
        let mut l = Ledger::default();
        l.sent.extend([(id(1), 1), (id(2), 0)]);
        assert_eq!(l.tally(), (2, 0, 0));
        l.got.extend([((1, id(1)), 1), ((0, id(2)), 1)]);
        assert_eq!(l.tally(), (0, 0, 0));
        l.got.insert((1, id(1)), 3);
        l.got.insert((0, id(1)), 1);
        assert_eq!(l.tally(), (0, 2, 1));
    }
}
