use laravel::db;
use laravel::http::{IntoResponse, Response};
use laravel::prelude::*;
use serde::Serialize;
use serde_json::{Value, json};

use super::{age, bytes, decimal, int, local, local_iso, mask, route_icon, route_label, transfer_icon, transfer_state};
use crate::services::health::{self, CertificateEnd};
use crate::services::support::now_ms;
use crate::services::{backup, pki_issuing};

const UNMEASURED: &str = "Ölçülemiyor";

#[derive(Serialize)]
struct Stat {
    label: &'static str,
    value: String,
    small: String,
    icon: &'static str,
}

fn stat(label: &'static str, value: impl Into<String>, small: impl Into<String>) -> Stat {
    let value = value.into();
    let icon = if value == UNMEASURED {
        "metric-unavailable"
    } else {
        stat_icon(label)
    };
    Stat {
        label,
        value,
        small: small.into(),
        icon,
    }
}

fn stat_icon(label: &str) -> &'static str {
    match label {
        "Etkin cihaz" => "metric-devices-active",
        "Çevrimiçi cihaz" => "device",
        "Kuyrukta" => "status-queued",
        "En eski bekleyen" => "metric-oldest-pending",
        "P2P / aktarmalı" => "metric-ratio",
        "Disk boş" => "metric-disk",
        "CPU yükü (1 dk)" => "metric-cpu",
        "Bellek kullanımı" => "metric-ram",
        "Sıcaklık" => "metric-temperature",
        "Temizlik gecikmesi" => "metric-cleanup",
        "Sohbet" => "chat-group",
        "Saklanan mesaj" => "chat-encrypted",
        "Teslim bekleyen" => "message-delivered-partial",
        _ => "",
    }
}

#[derive(Serialize)]
pub struct TransferRow {
    reference: String,
    state: &'static str,
    tone: &'static str,
    icon: &'static str,
    route: &'static str,
    route_icon: &'static str,
    size: String,
    updated: String,
    expires: String,
}

#[derive(db::FromRow)]
struct TransferDb {
    id: String,
    state: String,
    route: String,
    size_bytes: i64,
    updated_at: i64,
    expires_at: i64,
}

impl TransferDb {
    fn row(self) -> TransferRow {
        let (state, tone) = transfer_state(&self.state);
        let terminal = matches!(
            self.state.as_str(),
            "DELIVERED" | "EXPIRED" | "CANCELLED" | "REJECTED" | "FAILED"
        );
        TransferRow {
            reference: mask(&self.id),
            state,
            tone,
            icon: transfer_icon(&self.state),
            route: route_label(&self.route),
            route_icon: route_icon(&self.route),
            size: bytes(self.size_bytes),
            updated: local(self.updated_at, false),
            expires: if terminal {
                "—".into()
            } else {
                local(self.expires_at, false)
            },
        }
    }
}

pub async fn index() -> laravel::Result<Response> {
    let board = match health::dashboard().await {
        Ok(board) => board,
        Err(_) => {
            return Ok(view("panel::admin.overview", data! { section => "overview", failed => true }).into_response());
        }
    };
    let now = now_ms();
    let mut stats = vec![
        stat("Etkin cihaz", int(board["activeDevices"].as_i64().unwrap_or(0)), ""),
        stat("Çevrimiçi cihaz", int(board["onlineDevices"].as_i64().unwrap_or(0)), ""),
        stat(
            "Kuyrukta",
            int(board["queue"]["count"].as_i64().unwrap_or(0)),
            format!("· {}", bytes(board["queue"]["bytes"].as_i64().unwrap_or(0))),
        ),
    ];
    stats.push(match board["queue"]["oldestPendingAt"].as_str() {
        Some(iso) => {
            let at = iso
                .parse::<laravel::time::Timestamp>()
                .map(|t| t.as_millisecond())
                .unwrap_or(now);
            stat("En eski bekleyen", age(now - at), local_iso(iso, false))
        }
        None => stat("En eski bekleyen", "—", "bekleyen yok"),
    });
    let routes = &board["routes"];
    stats.push(match routes["p2pRatio"].as_f64() {
        Some(ratio) => stat(
            "P2P / aktarmalı",
            format!("%{}", decimal(ratio * 100.0, 0)),
            format!(
                "/ %{} · {} / {}",
                decimal((1.0 - ratio) * 100.0, 0),
                int(routes["p2p"].as_i64().unwrap_or(0)),
                int(routes["relayed"].as_i64().unwrap_or(0))
            ),
        ),
        None => stat("P2P / aktarmalı", UNMEASURED, "teslim edilmiş aktarım yok"),
    });
    stats.push(
        match (
            board["disk"]["totalBytes"].as_i64(),
            board["disk"]["freeBytes"].as_i64(),
        ) {
            (Some(total), Some(free)) if total > 0 => stat(
                "Disk boş",
                bytes(free),
                format!("· %{}", decimal(free as f64 * 100.0 / total as f64, 0)),
            ),
            _ => stat("Disk boş", UNMEASURED, ""),
        },
    );
    stats.push(match board["cpuLoad1"].as_f64() {
        Some(load) => stat("CPU yükü (1 dk)", decimal(load, 2), ""),
        None => stat("CPU yükü (1 dk)", UNMEASURED, ""),
    });
    stats.push(
        match (
            board["memory"]["totalKb"].as_i64(),
            board["memory"]["availableKb"].as_i64(),
        ) {
            (Some(total), Some(available)) => stat(
                "Bellek kullanımı",
                bytes((total - available) * 1024),
                format!("/ {}", bytes(total * 1024)),
            ),
            _ => stat("Bellek kullanımı", UNMEASURED, ""),
        },
    );
    stats.push(match board["temperatureC"].as_f64() {
        Some(c) => stat("Sıcaklık", decimal(c, 1), "°C"),
        None => stat("Sıcaklık", UNMEASURED, ""),
    });
    stats.push(stat(
        "Temizlik gecikmesi",
        int(board["cleanupLagSecs"].as_i64().unwrap_or(0)),
        "sn",
    ));

    let messaging = messaging_counts().await?;
    let upkeep = upkeep().await?;
    let alerts: Vec<&Value> = upkeep
        .iter()
        .filter(|r| r["tone"] == "warn" || r["tone"] == "err")
        .collect();
    let alert_tone = if alerts.iter().any(|r| r["tone"] == "err") {
        "err"
    } else {
        "warn"
    };
    let (ready, checks) = health::ready().await;
    let checks: Vec<Value> = [
        ("database", "Veritabanı"),
        ("schema", "Şema"),
        ("disk", "Disk"),
        ("clock", "Saat"),
        ("cleanupWorker", "Temizlik işçisi"),
    ]
    .iter()
    .map(|(key, label)| json!({"label": label, "ok": checks["checks"][key].as_bool().unwrap_or(false)}))
    .collect();
    let recent: Vec<TransferRow> = db::query!(
        "SELECT id, state, route, size_bytes, updated_at, expires_at FROM transfers ORDER BY updated_at DESC, id DESC LIMIT 5"
    )
    .select_as::<TransferDb>()
    .await?
    .into_iter()
    .map(TransferDb::row)
    .collect();
    let measured = board["measuredAt"]
        .as_str()
        .map(|iso| local_iso(iso, true))
        .unwrap_or_default();
    Ok(view(
        "panel::admin.overview",
        data! { section => "overview", failed => false, stats, upkeep, alerts, alert_tone, messaging, ready, checks, recent, measured },
    )
    .into_response())
}

const DAY_MS: i64 = 86_400_000;

fn upkeep_row(label: &str, tone: &str, state: impl Into<String>, detail: impl Into<String>) -> Value {
    json!({"label": label, "tone": tone, "state": state.into(), "detail": detail.into()})
}

/// One certificate: an early warning, red from a week before the end. Device certificates live 90
/// days and are cut to the end of their CA, so that one has to be replaced sooner.
fn certificate_row(label: &str, name: &str, end: Option<&CertificateEnd>) -> Value {
    let Some(end) = end else {
        return upkeep_row(label, "warn", "Okunamadı", "Dosyanın yerini ve iznini denetleyin.");
    };
    let (Some(at), Some(days)) = (end.not_after, end.days_left) else {
        return upkeep_row(
            label,
            "mute",
            "Bitişi bilinmiyor",
            if name == "adminBrowser" {
                "Yönetici yeniden oturum açınca görünür."
            } else {
                "Sertifika dosyasını denetleyin."
            },
        );
    };
    let warn = if name == "issuingCa" { 120 } else { 90 };
    let (tone, state) = match days {
        d if d < 0 => ("err", "Süresi doldu".to_string()),
        0 => ("err", "Bir günden az kaldı".to_string()),
        d if d <= 7 => ("err", format!("{d} gün kaldı")),
        d if d <= warn => ("warn", format!("{d} gün kaldı")),
        d => ("ok", format!("{} gün kaldı", int(d))),
    };
    upkeep_row(label, tone, state, format!("Bitiş {}", local(at, false)))
}

/// What stops the node one day if nobody looks after it: certificates, backups, the directory.
async fn upkeep() -> laravel::Result<Vec<Value>> {
    let ends = health::certificate_ends().await?;
    // The edge signs no certificates without an issuing CA; only a configured one can be missing.
    let signs = !matches!(pki_issuing::load(), Ok(None));
    let mut rows = Vec::new();
    for (name, label, expected) in [
        ("server", "Sunucu sertifikası", true),
        ("clientCa", "İstemci CA", true),
        ("issuingCa", "Sertifika veren CA", signs),
        ("issuingRoot", "Sertifika veren CA'nın kökü", signs),
        ("adminBrowser", "Yönetici sertifikası (ilk bitecek olan)", false),
    ] {
        let end = ends.iter().find(|c| c.name == name);
        if expected || end.is_some() {
            rows.push(certificate_row(label, name, end));
        }
    }
    let now = now_ms();
    rows.push(match backup::last_success().await? {
        None => upkeep_row(
            "Son yedek",
            "warn",
            "Düzenli yedek yok",
            "Bu düğümde alınmış yedek kaydı bulunamadı.",
        ),
        Some(at) => upkeep_row(
            "Son yedek",
            if now - at > 2 * DAY_MS { "warn" } else { "ok" },
            format!("{} önce", age(now - at)),
            local(at, false),
        ),
    });
    let ldap = super::settings::ldap_view().await;
    let detail = match (ldap["configured"].as_bool(), ldap["tone"].as_str()) {
        (Some(true), _) => format!(
            "Son eşitleme: {} · {}",
            ldap["last_sync"].as_str().unwrap_or("—"),
            ldap["last_result"].as_str().unwrap_or("—")
        ),
        (_, Some("err")) => ldap["last_result"].as_str().unwrap_or_default().into(),
        _ => String::new(),
    };
    rows.push(upkeep_row(
        "Kurum dizini (LDAP)",
        ldap["tone"].as_str().unwrap_or("mute"),
        ldap["state"].as_str().unwrap_or("—"),
        detail,
    ));
    Ok(rows)
}

/// Aggregate messaging counts only: no conversation titles, members or bodies (ADR 0003).
async fn messaging_counts() -> laravel::Result<Vec<Stat>> {
    let conversations = db::query!("SELECT COUNT(*) FROM conversations")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let stored = db::query!("SELECT COUNT(*) FROM messages WHERE purged_at IS NULL")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let pending = db::query!(
        "SELECT COUNT(*) FROM message_deliveries d JOIN messages m ON m.id = d.message_id WHERE d.acked_at IS NULL AND m.purged_at IS NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(vec![
        stat("Sohbet", int(conversations), ""),
        stat("Saklanan mesaj", int(stored), "şifreli"),
        stat("Teslim bekleyen", int(pending), "cihaz teslimi"),
    ])
}

#[laravel::query]
pub struct TransferFilter {
    state: Option<String>,
    route: Option<String>,
    before: Option<String>,
}

const STATES: [&str; 11] = [
    "PREPARING",
    "NEGOTIATING",
    "DIRECT",
    "UPLOADING",
    "QUEUED",
    "DOWNLOADING",
    "DELIVERED",
    "EXPIRED",
    "CANCELLED",
    "REJECTED",
    "FAILED",
];
const PAGE: i64 = 50;

pub async fn transfers(Query(filter): Query<TransferFilter>) -> laravel::Result<Response> {
    let state = filter
        .state
        .filter(|s| STATES.contains(&s.as_str()))
        .unwrap_or_default();
    let route = filter
        .route
        .filter(|r| ["P2P", "TCP", "STORE"].contains(&r.as_str()))
        .unwrap_or_default();
    let (before_at, before_id) = filter
        .before
        .as_deref()
        .and_then(|c| c.split_once('_'))
        .and_then(|(at, id)| Some((at.parse::<i64>().ok()?, id.to_string())))
        .unwrap_or((i64::MAX, String::new()));
    let limit = PAGE + 1;
    let mut rows = db::query!(
        "SELECT id, state, route, size_bytes, updated_at, expires_at FROM transfers
         WHERE ({state} = '' OR state = {state}) AND ({route} = '' OR route = {route})
           AND (updated_at < {before_at} OR (updated_at = {before_at} AND {before_id} != '' AND id < {before_id}))
         ORDER BY updated_at DESC, id DESC LIMIT {limit}"
    )
    .select_as::<TransferDb>()
    .await?;
    let next = if rows.len() as i64 > PAGE {
        rows.truncate(PAGE as usize);
        rows.last().map(|r| format!("{}_{}", r.updated_at, r.id))
    } else {
        None
    };
    let states: Vec<Value> = STATES
        .iter()
        .map(|s| json!({"value": s, "label": transfer_state(s).0}))
        .collect();
    let items: Vec<TransferRow> = rows.into_iter().map(TransferDb::row).collect();
    let paged = filter.before.is_some();
    Ok(view(
        "panel::admin.transfers",
        data! { section => "transfers", items, states, state, route, next, paged },
    )
    .into_response())
}
