use laravel::http::{IntoResponse, Request, Response};
use laravel::prelude::*;
use serde_json::{Value, json};

use super::{actor, back_err, back_msg, back_ok, confirmed, local, local_iso, mask};
use crate::services::service_keys::{self, CreatedServiceKey, NewServiceKey};
use crate::services::support::now_ms;

async fn page(created: Option<CreatedServiceKey>) -> laravel::Result<Response> {
    let keys = match service_keys::list().await {
        Ok(keys) => keys,
        Err(_) => {
            return Ok(view(
                "panel::admin.service_keys",
                data! { section => "service_keys", failed => true },
            )
            .into_response());
        }
    };
    let now = now_ms();
    let items: Vec<Value> = keys
        .iter()
        .map(|k| {
            let (label, tone) = match (k.revoked_at, k.expires_at <= now) {
                (Some(_), _) => ("Kapatıldı", "err"),
                (None, true) => ("Süresi doldu", "mute"),
                (None, false) => ("Etkin", "ok"),
            };
            json!({
                "id": k.id, "name": k.name, "scope": k.scope,
                "cert": k.cert_fingerprint.as_deref().map(mask).unwrap_or_else(|| "—".into()),
                "created": local(k.created_at, false), "expires": local(k.expires_at, false),
                "status_label": label, "tone": tone, "active": tone == "ok",
            })
        })
        .collect();
    let created = created.map(|c| json!({"secret": c.secret, "expires": local_iso(&c.expires_at, false)}));
    Ok(view(
        "panel::admin.service_keys",
        data! { section => "service_keys", failed => false, items, created },
    )
    .into_response())
}

pub async fn index() -> laravel::Result<Response> {
    page(None).await
}

#[laravel::input]
struct KeyForm {
    name: Option<String>,
    cert_fingerprint: Option<String>,
    ttl_days: Option<i64>,
}

/// The secret appears only in this response (no-store); it is never stored in the session.
pub async fn store(request: Request) -> laravel::Result<Response> {
    let form: KeyForm = request.parse()?;
    let (Some(name), Some(cert)) = (
        form.name.filter(|n| !n.trim().is_empty()),
        form.cert_fingerprint.filter(|c| !c.trim().is_empty()),
    ) else {
        return back_msg(
            &request,
            "/admin/service-keys",
            "Ad ve toplayıcı sertifika parmak izi zorunludur.",
        );
    };
    let input = NewServiceKey {
        name: name.trim().into(),
        cert_fingerprint: cert.trim().into(),
        ttl_days: form.ttl_days,
    };
    match service_keys::create(&actor(&request)?, input).await {
        Ok(created) => page(Some(created)).await,
        Err(error) => back_err(&request, "/admin/service-keys", &error),
    }
}

/// A key in use is closed for good, so it takes a second step.
pub async fn destroy(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    if !confirmed(&request)? {
        let keys = match service_keys::list().await {
            Ok(keys) => keys,
            Err(error) => return back_err(&request, "/admin/service-keys", &error),
        };
        if let Some(key) = keys.into_iter().find(|k| k.id == id && k.revoked_at.is_none()) {
            let rows = vec![
                json!({"label": "Servis anahtarı", "value": key.name}),
                json!({"label": "Kapsam", "value": key.scope}),
                json!({"label": "Bitiş", "value": local(key.expires_at, false)}),
            ];
            return Ok(view(
                "panel::admin.revoke_confirm",
                data! {
                    section => "service_keys", title => "Servis anahtarını kapat", rows,
                    effect => "Bu anahtarı kullanan ölçüm toplayıcı hemen reddedilir. Yeniden ölçüm almak için yeni bir anahtar oluşturmanız gerekir.",
                    action => format!("/admin/service-keys/{id}/revoke"), button => "Anahtarı kalıcı olarak kapat", back => "/admin/service-keys",
                },
            )
            .into_response());
        }
    }
    match service_keys::revoke(&actor(&request)?, &id).await {
        Ok(()) => back_ok(&request, "/admin/service-keys", "Servis anahtarı kapatıldı."),
        Err(error) => back_err(&request, "/admin/service-keys", &error),
    }
}
