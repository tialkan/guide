use guide_contracts::Role;
use laravel::db;
use laravel::http::{IntoResponse, Request, Response};
use laravel::prelude::*;
use serde_json::{Value, json};

use super::{actor, back_err, back_msg, back_ok, confirmed, int, local, local_iso, mask};
use crate::services::auth;
use crate::services::identity::{self, DevicePatch, EnrollmentCode, NewEnrollment};
use crate::services::support::now_ms;

/// Lifetimes offered for an enrollment code; the longest is the API's limit. The first is the default.
const CODE_MINUTES: [i64; 3] = [15, 30, 60];

fn device_status(status: &str) -> (&'static str, &'static str) {
    match status {
        "PENDING" => ("Onay bekliyor", "warn"),
        "ACTIVE" => ("Etkin", "ok"),
        "REVOKED" => ("Kapatıldı", "err"),
        _ => ("Bilinmiyor", "mute"),
    }
}

async fn page(enrollment: Option<(EnrollmentCode, String)>) -> laravel::Result<Response> {
    let (devices, users) = match (identity::list_devices().await, identity::list_users().await) {
        (Ok(d), Ok(u)) => (d, u),
        _ => return Ok(view("panel::admin.devices", data! { section => "devices", failed => true }).into_response()),
    };
    let now = now_ms();
    let rows: Vec<Value> = devices
        .iter()
        .map(|d| {
            let (label, tone) = device_status(&d.status);
            json!({
                "id": d.id, "name": d.name, "username": d.username, "status": d.status, "status_label": label, "tone": tone,
                "icon": match d.status.as_str() { "PENDING" => "device-pending", "REVOKED" => "device-revoked", _ => "device" },
                // Only a hint of the server-side fingerprint: the full value must come from the employee's screen.
                "key_hint": mask(&d.key_fingerprint), "key_version": d.key_version,
                "created": local(d.created_at, false),
                "approved": d.approved_at.map(|t| local(t, false)).unwrap_or_else(|| "—".into()),
                "cert_end": d.cert_not_after.map(|t| local(t, false)).unwrap_or_else(|| "—".into()),
                "cert_expired": d.status == "ACTIVE" && d.cert_not_after.is_some_and(|t| t <= now),
            })
        })
        .collect();
    let pending: Vec<&Value> = rows.iter().filter(|d| d["status"] == "PENDING").collect();
    let others: Vec<&Value> = rows.iter().filter(|d| d["status"] != "PENDING").collect();
    let eligible: Vec<Value> = users
        .iter()
        .filter(|u| u.status == "ACTIVE" && u.roles.contains(&Role::User))
        .map(|u| json!({"id": u.id, "label": format!("{} ({})", u.username, u.display_name)}))
        .collect();
    let code =
        enrollment.map(|(e, user)| json!({"code": e.code, "expires": local_iso(&e.expires_at, false), "user": user}));
    let response = view(
        "panel::admin.devices",
        data! { section => "devices", failed => false, pending, others, eligible, code, code_minutes => CODE_MINUTES },
    )
    .into_response();
    Ok(response)
}

pub async fn index() -> laravel::Result<Response> {
    page(None).await
}

#[laravel::input]
struct ApproveForm {
    key_fingerprint: Option<String>,
}

pub async fn approve(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let form: ApproveForm = request.parse()?;
    let fingerprint = form
        .key_fingerprint
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty());
    if fingerprint.is_none() {
        return back_msg(&request, "/admin/devices", super::message("fingerprint_required"));
    }
    let patch = DevicePatch {
        action: "approve".into(),
        key_fingerprint: fingerprint,
    };
    match identity::update_device(&actor(&request)?, &id, patch).await {
        Ok(device) => back_ok(
            &request,
            "/admin/devices",
            format!("{} onaylandı. Çalışan artık giriş yapabilir.", device.name),
        ),
        Err(error) => back_err(&request, "/admin/devices", &error),
    }
}

#[derive(db::FromRow)]
struct ActiveDevice {
    name: String,
    username: String,
    transfers: i64,
}

/// An active device is closed for good, so it takes a second step; a pending one is refused at once.
pub async fn revoke(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    if !confirmed(&request)? {
        let active = db::query!(
            "SELECT d.name, u.username,
                    (SELECT COUNT(*) FROM transfers t WHERE (t.sender_device_id = d.id OR t.recipient_device_id = d.id)
                       AND t.state NOT IN ('DELIVERED','EXPIRED','CANCELLED','REJECTED','FAILED')) AS transfers
             FROM devices d JOIN users u ON u.id = d.user_id WHERE d.id = {id} AND d.status = 'ACTIVE'"
        )
        .select_one_as::<ActiveDevice>()
        .await?;
        if let Some(device) = active {
            let rows = vec![
                json!({"label": "Cihaz", "value": device.name}),
                json!({"label": "Kullanıcı", "value": device.username}),
                json!({"label": "Açık aktarım", "value": int(device.transfers)}),
            ];
            return Ok(view(
                "panel::admin.revoke_confirm",
                data! {
                    section => "devices", title => "Cihazı kapat", rows,
                    effect => "Cihazın oturumları kapanır, açık aktarımları durur, sertifikası ve anahtarı geçersiz olur. Kullanıcı bu cihazı yeniden kullanmak için yeni kayıt koduyla kaydolmalı ve yeniden onay almalıdır.",
                    action => format!("/admin/devices/{id}/revoke"), button => "Cihazı kalıcı olarak kapat", back => "/admin/devices",
                },
            )
            .into_response());
        }
    }
    let patch = DevicePatch {
        action: "revoke".into(),
        key_fingerprint: None,
    };
    match identity::update_device(&actor(&request)?, &id, patch).await {
        Ok(device) => back_ok(
            &request,
            "/admin/devices",
            format!("{} kapatıldı; açık aktarımları ve oturumları durduruldu.", device.name),
        ),
        Err(error) => back_err(&request, "/admin/devices", &error),
    }
}

#[laravel::input]
struct EnrollmentForm {
    user_id: Option<String>,
    ttl_minutes: Option<String>,
}

/// The code is rendered once in this response (no-store) and is never put into the session.
pub async fn store_enrollment(request: Request) -> laravel::Result<Response> {
    let form: EnrollmentForm = request.parse()?;
    let Some(user_id) = form.user_id.and_then(|u| u.parse::<uuid::Uuid>().ok()) else {
        return back_msg(&request, "/admin/devices", "Kayıt kodu için bir kullanıcı seçin.");
    };
    // The service would shorten an overlong lifetime without a word.
    let minutes = match form.ttl_minutes.as_deref() {
        None => Some(CODE_MINUTES[0]),
        Some(text) => text.trim().parse().ok().filter(|m| CODE_MINUTES.contains(m)),
    };
    let Some(minutes) = minutes else {
        return back_msg(
            &request,
            "/admin/devices",
            "Kod süresi 15, 30 ya da 60 dakika olabilir. Kod üretilmedi.",
        );
    };
    let label = auth::find_user(&user_id.to_string())
        .await
        .ok()
        .flatten()
        .map(|u| u.username)
        .unwrap_or_default();
    match identity::create_enrollment(
        &actor(&request)?,
        NewEnrollment {
            user_id,
            ttl_secs: Some(minutes * 60),
        },
    )
    .await
    {
        Ok(code) => page(Some((code, label))).await,
        Err(error) => back_err(&request, "/admin/devices", &error),
    }
}
