//! Admin panel (A5) guards, section 4.1.2 and 4.1.6.
//!
//! * [`panel_guard`] (global, `/admin` only): the TLS client certificate must be the browser
//!   certificate of an active administrator and the peer must pass the CIDR policy, otherwise not
//!   even the login page is shown. Every state-changing request must carry an `Origin` equal to
//!   this host. Every `/admin` response gets CSP, `X-Frame-Options: DENY`,
//!   `Referrer-Policy: same-origin` (no-referrer would make browsers send `Origin: null` on form POSTs) and `Cache-Control: no-store`; the framework's readable
//!   `XSRF-TOKEN` cookie is dropped (forms carry `_token`).
//! * [`panel_session`] (route middleware): the CSRF token is checked on every POST even when the
//!   browser claims `Sec-Fetch-Site: same-origin`, and the cookie session must point at a live
//!   `auth_sessions` row bound to this certificate (10 min idle, 8 h absolute). Revoking the row
//!   (logout, "oturumları kapat", lock, role or password change) ends the panel session.

use axum::http::{HeaderValue, Method, header};
use laravel::db;
use laravel::http::{IntoResponse, Next, Redirect, Request, Response, StatusCode, middleware};
use laravel::prelude::*;

use super::audit_refusal;
use crate::services::auth::{self, PeerInfo};
use crate::services::support::now_ms;

/// Session keys (the session itself holds no secret: only the `auth_sessions` id).
pub const SESSION_ID: &str = "panel_sid";
pub const SESSION_USER: &str = "panel_uid";
/// Inactivity limit.
pub const IDLE_MS: i64 = 10 * 60 * 1000;
/// Absolute limit from login.
pub const ABSOLUTE_MS: i64 = 8 * 3600 * 1000;

pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; \
                       connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";

fn is_panel(path: &str) -> bool {
    path == "/admin" || path.starts_with("/admin/")
}

fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The administrator owning this browser certificate, if any.
pub async fn admin_for_certificate(fingerprint: &str) -> laravel::Result<Option<String>> {
    db::query!(
        "SELECT id FROM users WHERE admin_cert_fingerprint = {fingerprint} AND status = 'ACTIVE' AND roles LIKE '%\"ADMIN\"%'"
    )
    .scalar::<String>()
    .await
}

#[middleware]
pub async fn panel_guard(request: Request, next: Next) -> Response {
    if !is_panel(request.path()) {
        return next.run(request).await;
    }
    let mut response = match gate(&request).await {
        Some((status, reason)) => {
            if status == StatusCode::FORBIDDEN {
                audit_refusal(status, &format!("panel_{reason}")).await;
            }
            refusal(status, reason, None)
        }
        None => next.run(request).await,
    };
    harden(&mut response);
    response
}

/// `None`: let the request through; otherwise the status and reason of the refusal page.
async fn gate(request: &Request) -> Option<(StatusCode, &'static str)> {
    let Some(peer) = request.extension::<PeerInfo>().cloned() else {
        return Some((StatusCode::FORBIDDEN, "certificate"));
    };
    if auth::check_cidr(peer.ip).await.is_err() {
        return Some((StatusCode::FORBIDDEN, "network"));
    }
    let Some(fingerprint) = peer.cert_fingerprint.as_deref() else {
        return Some((StatusCode::FORBIDDEN, "certificate"));
    };
    if peer.cert_expired() {
        return Some((StatusCode::FORBIDDEN, auth::CERT_EXPIRED));
    }
    match admin_for_certificate(fingerprint).await {
        Ok(Some(_)) => {}
        Ok(None) => return Some((StatusCode::FORBIDDEN, "certificate_unknown")),
        Err(_) => return Some((StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
    }
    if !is_safe(request.method()) && !same_origin(request) {
        return Some((StatusCode::FORBIDDEN, "origin"));
    }
    None
}

/// `Origin` must name this very host over https. A missing Origin on a POST is refused too.
fn same_origin(request: &Request) -> bool {
    let (Some(origin), Some(host)) = (request.header("origin"), request.header("host")) else {
        return false;
    };
    !host.is_empty() && origin == format!("https://{host}")
}

/// Render a refusal page (no session data, no form) as a full response.
pub fn refusal(status: StatusCode, reason: &str, detail: Option<&str>) -> Response {
    let html = view(
        "panel::admin.refused",
        data! { reason => reason, detail => detail, status => status.as_u16() },
    )
    .render();
    match html {
        Ok(html) => (status, html).into_response(),
        Err(_) => (status, "Erişim reddedildi.").into_response(),
    }
}

fn harden(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    headers.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    let cookies: Vec<HeaderValue> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|value| !value.to_str().is_ok_and(|v| v.starts_with("XSRF-TOKEN=")))
        .cloned()
        .collect();
    headers.remove(header::SET_COOKIE);
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie);
    }
}

#[laravel::input]
struct CsrfField {
    #[serde(rename = "_token")]
    token: Option<String>,
}

/// Routes that run without a panel session (the certificate gate still applies).
fn is_public(path: &str) -> bool {
    path == "/admin/login"
}

#[middleware]
pub async fn panel_session(mut request: Request, next: Next) -> laravel::Result<Response> {
    let session = request.session()?.clone();
    if !is_safe(request.method()) {
        request.load_input().await?;
        let field: CsrfField = request.parse().unwrap_or(CsrfField { token: None });
        let expected = session.token();
        let given = field.token.unwrap_or_default();
        if expected.is_empty() || !constant_eq(given.as_bytes(), expected.as_bytes()) {
            audit_refusal(StatusCode::FORBIDDEN, "panel_csrf").await;
            return Ok(refusal(StatusCode::FORBIDDEN, "csrf", None));
        }
    }
    let fingerprint = request
        .extension::<PeerInfo>()
        .and_then(|p| p.cert_fingerprint.clone())
        .unwrap_or_default();
    let flash_ok: Option<String> = session.get("flash_ok");
    let flash_err: Option<String> = session.get("flash_err");
    laravel::view::share("flash_ok", flash_ok);
    laravel::view::share("flash_err", flash_err);
    laravel::view::share("node_id", crate::config::guide::Guide::current().node_id());
    laravel::view::share("admin", Option::<serde_json::Value>::None);

    let live = live_session(&session, &fingerprint).await?;
    if is_public(request.path()) {
        if live.is_some() && is_safe(request.method()) {
            return Ok(Redirect::to("/admin").into_response());
        }
        return Ok(next.run(request).await);
    }
    let Some(admin) = live else {
        let had = session.has(SESSION_ID);
        session.forget(SESSION_ID);
        session.forget(SESSION_USER);
        if had {
            session.flash("flash_err", "Oturumunuz sona erdi (10 dakika hareketsizlik, 8 saat üst sınır veya yönetici işlemi). Yeniden giriş yapın.");
        }
        return Ok(Redirect::to("/admin/login").status(303).into_response());
    };
    laravel::view::share(
        "admin",
        serde_json::json!({ "id": admin.user_id, "display_name": admin.display_name }),
    );
    Ok(next.run(request).await)
}

pub struct LiveAdmin {
    pub user_id: String,
    pub display_name: String,
    pub session_id: String,
}

#[derive(db::FromRow)]
struct PanelSessionRow {
    user_id: String,
    device_id: Option<String>,
    cert_fingerprint: String,
    created_at: i64,
    expires_at: i64,
    rotated_at: Option<i64>,
    revoked_at: Option<i64>,
}

/// The panel session is alive: the row exists, is not revoked, is within both limits, belongs to
/// this certificate and to an active administrator whose browser certificate it is. Touches the
/// row (last activity) on success; revokes it once a limit has passed.
pub async fn live_session(session: &Session, fingerprint: &str) -> laravel::Result<Option<LiveAdmin>> {
    let (Some(id), Some(uid)) = (session.get::<String>(SESSION_ID), session.get::<String>(SESSION_USER)) else {
        return Ok(None);
    };
    let row = db::query!(
        "SELECT user_id, device_id, cert_fingerprint, created_at, expires_at, rotated_at, revoked_at FROM auth_sessions WHERE id = {id}"
    )
    .select_one_as::<PanelSessionRow>()
    .await?;
    let Some(row) = row else { return Ok(None) };
    let now = now_ms();
    let last = row.rotated_at.unwrap_or(row.created_at);
    if row.revoked_at.is_some()
        || row.device_id.is_some()
        || row.user_id != uid
        || row.cert_fingerprint != fingerprint
        || fingerprint.is_empty()
    {
        return Ok(None);
    }
    if now >= row.expires_at || now >= row.created_at + ABSOLUTE_MS || now >= last + IDLE_MS {
        let reason = if now >= last + IDLE_MS {
            "PANEL_IDLE"
        } else {
            "PANEL_EXPIRED"
        };
        auth::revoke_session_rows(&id, reason).await?;
        return Ok(None);
    }
    let Some(user) = auth::find_user(&uid).await? else {
        return Ok(None);
    };
    let admin = user.status == "ACTIVE"
        && user.roles().contains(&guide_contracts::Role::Admin)
        && user.admin_cert_fingerprint.as_deref() == Some(fingerprint);
    if !admin {
        return Ok(None);
    }
    db::query!("UPDATE auth_sessions SET rotated_at = {now} WHERE id = {id} AND revoked_at IS NULL")
        .update()
        .await?;
    Ok(Some(LiveAdmin {
        user_id: user.id,
        display_name: user.display_name,
        session_id: id,
    }))
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
