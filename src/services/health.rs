//! Readiness, dashboard aggregates, metrics and the masked audit view.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};

use laravel::db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::support::{ApiResult, data_dir, iso, now_ms};
use crate::transfers::{cleanup, store};

pub async fn ready() -> (bool, Value) {
    let database = db::query!("SELECT 1").scalar::<i64>().await.is_ok();
    let schema = db::query!("SELECT version FROM settings WHERE id = 1")
        .scalar::<i64>()
        .await
        .ok()
        .flatten()
        .is_some();
    let floor = crate::config::guide::Guide::current().min_free_percent();
    let disk = store::disk_space().map(|(total, free)| free >= total / 100 * floor);
    let now = now_ms();
    let clock = now > 1_735_689_600_000 && !crate::transfers::clock::paused();
    let last = cleanup::last_run();
    // `serve --no-cleanup`: the start-up reconcile pass sets `last_run`, but no worker follows.
    let worker = cleanup::enabled() && last > 0 && now - last <= 3 * cleanup::INTERVAL_SECS as i64 * 1000;
    let ok = database && schema && disk.unwrap_or(false) && clock && worker;
    // Production replaces the 503 body with a generic error, so operators learn which check
    // failed from the log. Logged on state changes only, not on every probe.
    static LAST_READY: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);
    let changed = LAST_READY
        .lock()
        .map(|mut last| last.replace(ok) != Some(ok))
        .unwrap_or(false);
    if changed && !ok {
        tracing::warn!(database, schema, disk = ?disk, clock, cleanup_worker = worker, cleanup_enabled = cleanup::enabled(), last_cleanup_ms = last, "GUIDE hazır değil");
    } else if changed {
        tracing::info!("GUIDE hazır");
    }
    (
        ok,
        json!({
            "status": if ok { "ready" } else { "not_ready" },
            "checks": {
                "database": database,
                "schema": schema,
                "disk": disk.map_or(json!("unavailable"), Value::Bool),
                "clock": clock,
                "cleanupWorker": worker,
            },
            "at": iso(now),
        }),
    )
}

pub async fn dashboard() -> ApiResult<Value> {
    let now = now_ms();
    let queue = db::query!(
        "SELECT COUNT(*) AS n, COALESCE(SUM(size_bytes + 16 * chunk_count), 0) AS bytes, MIN(created_at) AS oldest
         FROM transfers WHERE state IN ('UPLOADING','QUEUED','DOWNLOADING')"
    )
    .select_one()
    .await?
    .expect("aggregate row");
    let delivered = db::query!(
        "SELECT SUM(CASE WHEN route = 'P2P' THEN 1 ELSE 0 END) AS p2p, SUM(CASE WHEN route IN ('TCP','STORE') THEN 1 ELSE 0 END) AS relayed
         FROM transfers WHERE state = 'DELIVERED'"
    )
    .select_one()
    .await?
    .expect("aggregate row");
    let p2p: Option<i64> = delivered.try_get("p2p")?;
    let relayed: Option<i64> = delivered.try_get("relayed")?;
    let (p2p, relayed) = (p2p.unwrap_or(0), relayed.unwrap_or(0));
    let devices = db::query!("SELECT COUNT(*) FROM devices WHERE status = 'ACTIVE'")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let pending_cleanup = db::query!("SELECT MIN(created_at) FROM outbox WHERE kind = 'cleanup' AND state != 'DONE'")
        .scalar::<Option<i64>>()
        .await?
        .flatten();
    let oldest: Option<i64> = queue.try_get("oldest")?;
    let disk = store::disk_space();
    let (cpu, memory, temperature) = system_sensors();
    Ok(json!({
        "measuredAt": iso(now),
        "activeDevices": devices,
        "onlineDevices": crate::signaling::hub().online_devices(),
        "queue": {
            "count": queue.try_get::<i64>("n")?,
            "bytes": queue.try_get::<i64>("bytes")?,
            "oldestPendingAt": oldest.map(iso),
        },
        "routes": {
            "p2p": p2p,
            "relayed": relayed,
            "p2pRatio": if p2p + relayed > 0 { json!(p2p as f64 / (p2p + relayed) as f64) } else { json!("unavailable") },
        },
        "disk": disk.map_or(json!("unavailable"), |(total, free)| json!({"totalBytes": total, "freeBytes": free})),
        "cleanupLagSecs": pending_cleanup.map_or(json!(0), |at| json!((now - at) / 1000)),
        "cpuLoad1": cpu,
        "memory": memory,
        "temperatureC": temperature,
    }))
}

fn system_sensors() -> (Value, Value, Value) {
    let cpu = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .map_or(json!("unavailable"), |v| json!(v));
    let memory = std::fs::read_to_string("/proc/meminfo").ok().and_then(|text| {
        let field = |name: &str| {
            text.lines()
                .find(|l| l.starts_with(name))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        };
        Some(json!({"totalKb": field("MemTotal:")?, "availableKb": field("MemAvailable:")?}))
    });
    let temperature = std::fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .map_or(json!("unavailable"), |m| json!(m / 1000.0));
    (cpu, memory.unwrap_or(json!("unavailable")), temperature)
}

/// A certificate this node depends on.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateEnd {
    pub name: &'static str,
    /// Unix ms; `None` while it is not known (an administrator who has not signed in since).
    pub not_after: Option<i64>,
    /// Whole days left, negative once expired.
    pub days_left: Option<i64>,
}

/// Ends of the server certificate, the client CA, the issuing CA with its root, and of the first
/// administrator browser certificate to expire.
pub async fn certificate_ends() -> ApiResult<Vec<CertificateEnd>> {
    let now = now_ms();
    let end = |name, not_after: Option<i64>| CertificateEnd {
        name,
        not_after,
        days_left: not_after.map(|at| (at - now).div_euclid(DAY_MS)),
    };
    let first = |pem: &str| guide_pki::cert_info_pem(pem).ok().map(|info| info.not_after * 1000);
    let mut out = Vec::new();
    let (server, _, client_ca) = crate::config::guide::Guide::current().tls_paths();
    for (name, path) in [("server", server), ("clientCa", client_ca)] {
        if let Ok(pem) = std::fs::read_to_string(path) {
            out.push(end(name, first(&pem)));
        }
    }
    if let Ok(Some(ca)) = super::pki_issuing::load() {
        out.push(end("issuingCa", ca.not_after().ok().map(|s| s * 1000)));
        out.push(end("issuingRoot", ca.root_pem().ok().and_then(|pem| first(&pem))));
    }
    let admins = db::query!(
        "SELECT admin_cert_not_after FROM users WHERE status = 'ACTIVE' AND roles LIKE '%\"ADMIN\"%'
           AND admin_cert_fingerprint IS NOT NULL ORDER BY admin_cert_not_after IS NULL, admin_cert_not_after LIMIT 1"
    )
    .scalar::<Option<i64>>()
    .await?;
    if let Some(admin) = admins {
        out.push(end("adminBrowser", admin));
    }
    Ok(out)
}

const DAY_MS: i64 = 86_400_000;
const WARN_DAYS: [i64; 4] = [7, 30, 60, 90];

/// Last check (day number) and the step each certificate was last warned at.
type Warned = HashMap<PathBuf, (i64, HashMap<&'static str, i64>)>;
static WARNED: LazyLock<Mutex<Warned>> = LazyLock::new(Default::default);

/// Once a day (called by every cleanup pass): log a warning when a certificate reaches 90, 60, 30
/// or 7 days, and daily from 7 on. Returns the names warned about.
pub async fn check_expiries() -> ApiResult<Vec<&'static str>> {
    let today = now_ms() / DAY_MS;
    let node = data_dir();
    if WARNED.lock().unwrap().get(&node).is_some_and(|(day, _)| *day == today) {
        return Ok(Vec::new());
    }
    let ends = certificate_ends().await?;
    let mut warned = WARNED.lock().unwrap();
    let (day, steps) = warned.entry(node).or_default();
    *day = today;
    let mut out = Vec::new();
    for CertificateEnd { name, days_left, .. } in ends {
        let Some(days) = days_left else { continue };
        let Some(step) = WARN_DAYS.into_iter().find(|step| days <= *step) else {
            steps.remove(name);
            continue;
        };
        if step > 7 && steps.insert(name, step) == Some(step) {
            continue;
        }
        if days < 0 {
            tracing::error!(certificate = name, "Sertifikanın süresi doldu.");
        } else {
            tracing::warn!(certificate = name, days, "Sertifikanın süresi doluyor.");
        }
        out.push(name);
    }
    Ok(out)
}

/// Aggregate-only metrics for the `metrics:read` service key.
pub async fn metrics() -> ApiResult<Value> {
    let states = db::query!("SELECT state, COUNT(*) AS n FROM transfers GROUP BY state")
        .select()
        .await?;
    let mut by_state = serde_json::Map::new();
    for row in states {
        by_state.insert(row.try_get::<String>("state")?, json!(row.try_get::<i64>("n")?));
    }
    let dashboard = dashboard().await?;
    let ldap = super::ldap::status().await;
    Ok(json!({
        "transfersByState": by_state,
        "queue": dashboard["queue"],
        "routes": dashboard["routes"],
        "disk": dashboard["disk"],
        "certificates": certificate_ends().await?,
        "lastBackupAt": super::backup::last_success().await?.map(iso),
        "ldap": {
            "enabled": ldap.enabled,
            "lastSyncAt": ldap.last_sync_at,
            "lastErrorCode": ldap.last_error_code,
        },
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFilter {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub after: Option<i64>,
    pub transfer: Option<String>,
    pub limit: Option<i64>,
}

fn mask(value: &Value) -> Value {
    value
        .as_str()
        .map_or(Value::Null, |s| json!(format!("{}…", &s[..s.len().min(8)])))
}

/// Read-only, masked, cursor-paged audit view for administrators. `chain` is the last finished
/// verification (`ok` null before the first one); a request never starts one.
pub async fn audit(filter: AuditFilter) -> ApiResult<Value> {
    let after = filter.after.unwrap_or(0);
    let limit = filter.limit.unwrap_or(50).clamp(1, 200);
    let kind = filter.kind.unwrap_or_default();
    let transfer = filter.transfer.unwrap_or_default();
    let rows = db::query!(
        "SELECT seq, event, hash FROM audit_events WHERE seq > {after} AND ({kind} = '' OR type = {kind})
         AND ({transfer} = '' OR transfer_ref = {transfer}) ORDER BY seq LIMIT {limit}"
    )
    .select()
    .await?;
    let mut items = Vec::new();
    let mut last = after;
    for row in rows {
        let seq: i64 = row.try_get("seq")?;
        let mut event: Value = serde_json::from_str(&row.try_get::<String>("event")?).map_err(laravel::Error::from)?;
        for field in ["actorRef", "deviceRef", "reasonCode"] {
            if let Some(value) = event.get(field).cloned() {
                let is_ref = field != "reasonCode" || value.as_str().is_some_and(|s| s.parse::<uuid::Uuid>().is_ok());
                if is_ref {
                    event[field] = mask(&value);
                }
            }
        }
        event["hash"] = json!(row.try_get::<String>("hash")?);
        items.push(event);
        last = seq;
    }
    let chain = match super::audit::last_verified() {
        Some(v) => json!({
            "ok": v.report.ok(),
            "events": v.report.events,
            "problems": v.report.problems,
            "verifiedAt": iso(v.at),
        }),
        None => json!({"ok": null, "events": 0, "problems": [], "verifiedAt": null}),
    };
    Ok(json!({"items": items, "nextAfter": last, "chain": chain}))
}
