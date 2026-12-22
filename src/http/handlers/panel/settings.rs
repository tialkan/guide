use std::net::IpAddr;

use axum::http::StatusCode;
use laravel::http::{IntoResponse, Request, Response};
use laravel::prelude::*;
use serde_json::{Value, json};

use super::{actor, back_ok, decimal, int, local};
use crate::config::guide::Guide;
use crate::services::auth::{PeerInfo, default_cidrs};
use crate::services::ldap;
use crate::services::settings::{self, Settings, SettingsPatch};

const GB: f64 = 1_000_000_000.0;

/// Form values in display units: minutes, GB, days, one CIDR per line.
#[laravel::input]
#[derive(Clone, Default)]
pub struct SettingsForm {
    version: Option<i64>,
    ttl_minutes: Option<String>,
    user_quota_gb: Option<String>,
    node_quota_gb: Option<String>,
    message_ttl_days: Option<String>,
    cidrs: Option<String>,
    p2p_cidrs: Option<String>,
    read_receipts: Option<String>,
    confirm: Option<String>,
    accept_lockout: Option<String>,
}

fn number(text: &Option<String>) -> Option<f64> {
    let text = text.as_deref()?.trim();
    let text = if text.contains(',') {
        text.replace('.', "").replace(',', ".")
    } else {
        text.to_string()
    };
    text.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn form_of(s: &Settings) -> Value {
    json!({
        "version": s.version,
        "ttl_minutes": s.ttl_secs / 60,
        "user_quota_gb": decimal(s.user_quota_bytes as f64 / GB, 1),
        "node_quota_gb": decimal(s.node_quota_bytes as f64 / GB, 1),
        "message_ttl_days": s.message_ttl_secs / 86400,
        "cidrs": s.cidr_list().join("\n"),
        "p2p_cidrs": s.p2p_cidr_list().join("\n"),
        "read_receipts": on_off(s.read_receipts_enabled),
    })
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

fn read_receipts_label(on: bool) -> String {
    if on { "Açık" } else { "Kapalı" }.into()
}

fn human_ttl(secs: i64) -> String {
    match secs {
        s if s % 86400 == 0 => format!("{} gün", s / 86400),
        s if s % 3600 == 0 => format!("{} sa", s / 3600),
        s => format!("{} dk", s / 60),
    }
}

async fn render(status: StatusCode, notice: Option<&str>, form: Option<Value>) -> laravel::Result<Response> {
    let current = match settings::current().await {
        Ok(current) => current,
        Err(_) => {
            return Ok(view("panel::admin.settings", data! { section => "settings", failed => true }).into_response());
        }
    };
    let summary = json!({
        "version": current.version,
        "ttl": human_ttl(current.ttl_secs),
        "user_quota": super::bytes(current.user_quota_bytes),
        "node_quota": super::bytes(current.node_quota_bytes),
        "message_ttl": format!("{} gün", current.message_ttl_secs / 86400),
        "read_receipts": read_receipts_label(current.read_receipts_enabled),
        "cidrs": if current.cidr_list().is_empty() { "Varsayılan özel ağlar (ADR 0006)".to_string() } else { current.cidr_list().join(", ") },
        "updated": if current.updated_at > 0 { local(current.updated_at, false) } else { "—".into() },
    });
    let form = form.unwrap_or_else(|| form_of(&current));
    let ldap = ldap_view().await;
    let page = view(
        "panel::admin.settings",
        data! { section => "settings", failed => false, summary, form, notice, ldap, confirm => Option::<Value>::None },
    );
    Ok((status, page).into_response())
}

pub async fn index() -> laravel::Result<Response> {
    render(StatusCode::OK, None, None).await
}

struct Plan {
    patch: SettingsPatch,
    changes: Vec<Value>,
    lockout: bool,
}

fn plan(form: &SettingsForm, current: &Settings, ip: Option<IpAddr>) -> Result<Plan, &'static str> {
    let ttl = number(&form.ttl_minutes).ok_or("invalid_ttl")?;
    let user_quota = number(&form.user_quota_gb).ok_or("invalid_quota")?;
    let node_quota = number(&form.node_quota_gb).ok_or("invalid_quota")?;
    let message_days = number(&form.message_ttl_days).ok_or("invalid_message_ttl")?;
    let cidrs: Vec<String> = form
        .cidrs
        .as_deref()
        .unwrap_or("")
        .split(['\n', ','])
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(String::from)
        .collect();
    let p2p_cidrs: Vec<String> = form
        .p2p_cidrs
        .as_deref()
        .unwrap_or("")
        .split(['\n', ','])
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(String::from)
        .collect();
    if p2p_cidrs.iter().any(|c| c.parse::<ipnet::IpNet>().is_err()) {
        return Err("invalid_cidr");
    }
    let nets: Vec<ipnet::IpNet> = cidrs
        .iter()
        .map(|c| c.parse())
        .collect::<Result<_, _>>()
        .map_err(|_| "invalid_cidr")?;
    // A field whose text is what the form showed is left alone, so display rounding
    // (minutes, 0.1 GB, days) never rewrites a value the administrator did not touch.
    let shown = form_of(current);
    let touched = |text: &Option<String>, key: &str| {
        let text = text.as_deref().unwrap_or("").trim().to_string();
        let shown = match &shown[key] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        text != shown
    };
    let patch = SettingsPatch {
        expected_version: form.version.unwrap_or(-1),
        ttl_secs: Some(if touched(&form.ttl_minutes, "ttl_minutes") {
            (ttl * 60.0).round() as i64
        } else {
            current.ttl_secs
        }),
        user_quota_bytes: Some(if touched(&form.user_quota_gb, "user_quota_gb") {
            (user_quota * GB).round() as i64
        } else {
            current.user_quota_bytes
        }),
        node_quota_bytes: Some(if touched(&form.node_quota_gb, "node_quota_gb") {
            (node_quota * GB).round() as i64
        } else {
            current.node_quota_bytes
        }),
        allowed_cidrs: Some(cidrs.clone()),
        message_ttl_secs: Some(if touched(&form.message_ttl_days, "message_ttl_days") {
            (message_days * 86400.0).round() as i64
        } else {
            current.message_ttl_secs
        }),
        // A form without the field (older page) leaves the narrowing alone, never clears it.
        p2p_cidrs: form.p2p_cidrs.as_ref().map(|_| p2p_cidrs.clone()),
        p2p_allow_mdns: None,
        audit_retention_days: None,
        disposal_retention_days: None,
        receipt_retention_days: None,
        directory_scope: None,
        // A form without the field (older page) leaves the policy alone.
        read_receipts_enabled: match form.read_receipts.as_deref() {
            Some("on") => Some(true),
            Some("off") => Some(false),
            Some(_) => return Err("invalid_read_receipts"),
            None => None,
        },
    };
    let mut changes = Vec::new();
    let mut change = |label: &str, old: String, new: String| {
        if old != new {
            changes.push(json!({"label": label, "old": old, "new": new}));
        }
    };
    change(
        "Aktarım süresi (TTL)",
        human_ttl(current.ttl_secs),
        human_ttl(patch.ttl_secs.unwrap()),
    );
    change(
        "Kullanıcı kotası",
        super::bytes(current.user_quota_bytes),
        super::bytes(patch.user_quota_bytes.unwrap()),
    );
    change(
        "Düğüm kotası",
        super::bytes(current.node_quota_bytes),
        super::bytes(patch.node_quota_bytes.unwrap()),
    );
    change(
        "Mesaj saklama süresi",
        format!("{} gün", current.message_ttl_secs / 86400),
        format!("{} gün", patch.message_ttl_secs.unwrap() / 86400),
    );
    let show = |list: &[String]| {
        if list.is_empty() {
            "Varsayılan özel ağlar".to_string()
        } else {
            list.join(", ")
        }
    };
    change("İzinli ağlar", show(&current.cidr_list()), show(&cidrs));
    let show_p2p = |list: &[String]| {
        if list.is_empty() {
            "İzinli ağların tümü".to_string()
        } else {
            list.join(", ")
        }
    };
    if let Some(on) = patch.read_receipts_enabled {
        change(
            "Okundu bilgisi",
            read_receipts_label(current.read_receipts_enabled),
            read_receipts_label(on),
        );
    }
    if form.p2p_cidrs.is_some() {
        change("P2P ağları", show_p2p(&current.p2p_cidr_list()), show_p2p(&p2p_cidrs));
    }
    // Would this administrator's own connection still pass check_cidr after the change?
    let install = Guide::current().cidrs().unwrap_or_default();
    let lists = if install.is_empty() && nets.is_empty() {
        vec![default_cidrs()]
    } else {
        vec![install, nets]
    };
    let lockout = ip.is_some_and(|ip| {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        lists
            .iter()
            .any(|list| !list.is_empty() && !list.iter().any(|net| net.contains(&ip)))
    });
    Ok(Plan {
        patch,
        changes,
        lockout,
    })
}

pub async fn update(request: Request) -> laravel::Result<Response> {
    let form: SettingsForm = request.parse()?;
    let echo = json!({
        "version": form.version, "ttl_minutes": form.ttl_minutes, "user_quota_gb": form.user_quota_gb,
        "node_quota_gb": form.node_quota_gb, "message_ttl_days": form.message_ttl_days, "cidrs": form.cidrs, "p2p_cidrs": form.p2p_cidrs,
        "read_receipts": form.read_receipts,
    });
    let current = settings::current().await?;
    if form.version != Some(current.version) {
        return render(StatusCode::CONFLICT, Some(super::message("version_conflict")), None).await;
    }
    let ip = request.extension::<PeerInfo>().map(|p| p.ip);
    let plan = match plan(&form, &current, ip) {
        Ok(plan) => plan,
        Err(code) => return render(StatusCode::UNPROCESSABLE_ENTITY, Some(super::message(code)), Some(echo)).await,
    };
    if plan.changes.is_empty() {
        return back_ok(&request, "/admin/settings", "Değişiklik yok; ayarlar aynı kaldı.");
    }
    let confirmed = form.confirm.as_deref() == Some("1");
    let accepted = form.accept_lockout.is_some();
    if !confirmed || (plan.lockout && !accepted) {
        let confirm = json!({ "changes": plan.changes, "lockout": plan.lockout, "missing_ack": confirmed && plan.lockout && !accepted });
        let page = view(
            "panel::admin.settings_confirm",
            data! { section => "settings", form => echo, confirm },
        );
        return Ok(page.into_response());
    }
    match settings::update(&actor(&request)?, plan.patch).await {
        Ok(view) => back_ok(
            &request,
            "/admin/settings",
            format!(
                "Ayarlar kaydedildi (sürüm {}). Yeni aktarımlar yeni değerleri kullanır; mevcut aktarımların süresi değişmez.",
                int(view.version)
            ),
        ),
        Err(error) if error.status == StatusCode::CONFLICT => {
            render(StatusCode::CONFLICT, Some(super::message("version_conflict")), None).await
        }
        Err(error) => {
            render(
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(super::message(error.code)),
                Some(echo),
            )
            .await
        }
    }
}

/// LDAP card (services::ldap): state, host, last sync; the bind password is never shown.
pub async fn ldap_view() -> Option<Value> {
    let status = ldap::status().await;
    let configured = status.enabled;
    let (state, tone) = match (configured, status.last_error_code.as_deref()) {
        (false, _) if ldap::config().is_err() => ("Hatalı yapılandırma", "err"),
        (false, _) => ("Yapılandırılmadı", "mute"),
        (true, Some(_)) => ("Hata", "err"),
        (true, None) => ("Etkin", "ok"),
    };
    Some(json!({
        "configured": configured, "state": state, "tone": tone,
        "server": match (&status.url_host, &status.mode) {
            (Some(host), Some(mode)) => format!("{host} ({mode})"),
            (Some(host), None) => host.clone(),
            _ => "—".into(),
        },
        "last_sync": status.last_sync_at.as_deref().map(|at| super::local_iso(at, false)).unwrap_or_else(|| "Henüz eşitlenmedi".into()),
        "last_result": match &status.last_error_code {
            Some(code) => format!("Başarısız ({})", ldap_message(code)),
            None => format!("{} dizin kullanıcısı", int(status.ldap_users)),
        },
        "result": Option::<Value>::None,
    }))
}

fn ldap_message(code: &str) -> String {
    match code {
        "ldap_disabled" => "dizin tümleştirmesi yapılandırılmamış".into(),
        "ldap_unreachable" => "dizin sunucusuna ulaşılamadı".into(),
        "ldap_unavailable" => "dizin şu an kullanılamıyor".into(),
        "ldap_service_bind_failed" => "servis hesabı bağlanamadı".into(),
        "ldap_bind_password_unreadable" => "bağlama parolası dosyası okunamadı".into(),
        "ldap_bind_password_permissions" => {
            "bağlama parolası dosyasını başka hesaplar okuyabiliyor; izni 0600 olmalı".into()
        }
        "ldap_ca_invalid" | "ldap_ca_unreadable" => "dizin CA dosyası okunamadı veya geçersiz".into(),
        "ldap_plaintext_refused" => "şifresiz LDAP reddedildi (ldaps veya StartTLS gerekli)".into(),
        "ldap_invalid_url" | "ldap_incomplete" | "ldap_invalid_filter" => {
            "dizin yapılandırması eksik veya geçersiz".into()
        }
        "ldap_search_failed" => "dizin araması başarısız".into(),
        "ldap_sync_empty" => "grup üye listesi boş geldi; hiçbir hesap değiştirilmedi".into(),
        other => format!("kod: {other}"),
    }
}

pub async fn test_ldap(request: Request) -> laravel::Result<Response> {
    match ldap::test_connection().await {
        Ok(result) if result.ok => back_ok(
            &request,
            "/admin/settings",
            format!("Dizin bağlantısı başarılı ({} ms).", int(result.elapsed_ms as i64)),
        ),
        Ok(result) => super::back_msg(
            &request,
            "/admin/settings",
            &format!(
                "Dizin bağlantısı başarısız: {}.",
                ldap_message(result.error_code.as_deref().unwrap_or("?"))
            ),
        ),
        Err(error) => super::back_msg(
            &request,
            "/admin/settings",
            &format!("Dizin bağlantısı sınanamadı: {}.", ldap_message(error.code)),
        ),
    }
}

pub async fn sync_ldap(request: Request) -> laravel::Result<Response> {
    match ldap::sync().await {
        Ok(report) => back_ok(
            &request,
            "/admin/settings",
            format!(
                "Eşitleme tamamlandı: {} hesap denetlendi, {} eklendi, {} devre dışı bırakıldı, {} rol değişti.",
                report.checked, report.provisioned, report.disabled, report.role_changes
            ),
        ),
        Err(error) => super::back_msg(
            &request,
            "/admin/settings",
            &format!("Eşitleme yapılamadı: {}.", ldap_message(error.code)),
        ),
    }
}
