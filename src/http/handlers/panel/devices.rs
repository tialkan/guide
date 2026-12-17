use guide_contracts::Role;
use laravel::http::{IntoResponse, Request, Response};
use laravel::prelude::*;
use serde_json::{Value, json};

use super::{actor, back_err, back_msg, back_ok, local, local_iso, mask};
use crate::services::identity::{self, DevicePatch, EnrollmentCode, NewEnrollment};

fn device_status(status: &str) -> (&'static str, &'static str) {
    match status {
        "PENDING" => ("Onay bekliyor", "warn"),
        "ACTIVE" => ("Etkin", "ok"),
        "REVOKED" => ("İptal edildi", "err"),
        _ => ("Bilinmiyor", "mute"),
    }
}

async fn page(enrollment: Option<(EnrollmentCode, String)>) -> laravel::Result<Response> {
    let (devices, users) = match (identity::list_devices().await, identity::list_users().await) {
        (Ok(d), Ok(u)) => (d, u),
        _ => return Ok(view("panel::admin.devices", data! { section => "devices", failed => true }).into_response()),
    };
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
        data! { section => "devices", failed => false, pending, others, eligible, code },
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

pub async fn revoke(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let patch = DevicePatch {
        action: "revoke".into(),
        key_fingerprint: None,
    };
    match identity::update_device(&actor(&request)?, &id, patch).await {
        Ok(device) => back_ok(
            &request,
            "/admin/devices",
            format!(
                "{} iptal edildi; açık aktarımları ve oturumları durduruldu.",
                device.name
            ),
        ),
        Err(error) => back_err(&request, "/admin/devices", &error),
    }
}

#[laravel::input]
struct EnrollmentForm {
    user_id: Option<String>,
}

/// The code is rendered once in this response (no-store) and is never put into the session.
pub async fn store_enrollment(request: Request) -> laravel::Result<Response> {
    let form: EnrollmentForm = request.parse()?;
    let Some(user_id) = form.user_id.and_then(|u| u.parse::<uuid::Uuid>().ok()) else {
        return back_msg(&request, "/admin/devices", "Kayıt kodu için bir kullanıcı seçin.");
    };
    let label = identity::list_users()
        .await
        .ok()
        .and_then(|users| users.into_iter().find(|u| u.id == user_id.to_string()))
        .map(|u| u.username)
        .unwrap_or_default();
    match identity::create_enrollment(
        &actor(&request)?,
        NewEnrollment {
            user_id,
            ttl_secs: None,
        },
    )
    .await
    {
        Ok(code) => page(Some((code, label))).await,
        Err(error) => back_err(&request, "/admin/devices", &error),
    }
}
