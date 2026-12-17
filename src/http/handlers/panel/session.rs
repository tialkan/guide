use laravel::db;
use laravel::http::{IntoResponse, Redirect, Request, Response};
use laravel::prelude::*;

use super::message;
use crate::http::middleware::panel::{SESSION_ID, SESSION_USER, live_session};
use crate::services::auth::{self, Peer, PeerInfo, Principal};
use crate::services::support::sha256_b64;

fn peer(request: &Request) -> Option<PeerInfo> {
    request.extension::<PeerInfo>().cloned()
}

pub async fn create(request: Request) -> laravel::Result<Response> {
    let fingerprint = peer(&request).and_then(|p| p.cert_fingerprint).unwrap_or_default();
    Ok(view(
        "panel::admin.login",
        data! { cert => super::mask(&fingerprint), error => Option::<String>::None, username => "" },
    )
    .into_response())
}

#[laravel::input]
struct LoginForm {
    username: Option<String>,
    password: Option<String>,
}

pub async fn store(request: Request) -> laravel::Result<Response> {
    let form: LoginForm = request.parse()?;
    let info = peer(&request).ok_or_else(|| laravel::Error::from(std::io::Error::other("no TLS peer")))?;
    let fingerprint = info.cert_fingerprint.clone().unwrap_or_default();
    let username = form.username.unwrap_or_default();
    let fail = |code: &str, username: &str| -> laravel::Result<Response> {
        let page = view(
            "panel::admin.login",
            data! { cert => super::mask(&fingerprint), error => message(code), username => username },
        );
        Ok((StatusCode::UNAUTHORIZED, page).into_response())
    };
    let password = form.password.unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        return fail("invalid_credentials", &username);
    }
    let peer = Peer(info.clone());
    let tokens = match auth::login(&peer, &username, &password).await {
        Ok(tokens) => tokens,
        Err(error) => return fail(error.code, &username),
    };
    // The panel keeps only the server-side session id; the token pair is discarded.
    let hash = sha256_b64(tokens.refresh_token.as_bytes());
    let row = db::query!("SELECT id, user_id FROM auth_sessions WHERE refresh_hash = {hash}")
        .select_one()
        .await?;
    let Some(row) = row else {
        return fail("internal", &username);
    };
    let (sid, uid): (String, String) = (row.try_get("id")?, row.try_get("user_id")?);
    let user = auth::find_user(&uid).await?;
    if !user.is_some_and(|u| u.roles().contains(&guide_contracts::Role::Admin)) {
        auth::revoke_session_rows(&sid, "NOT_ADMIN").await?;
        return fail("device_not_allowed", &username);
    }
    let session = request.session()?;
    session.regenerate()?;
    session.put(SESSION_ID, &sid);
    session.put(SESSION_USER, &uid);
    Ok(Redirect::to("/admin").status(303).into_response())
}

pub async fn destroy(request: Request) -> laravel::Result<Response> {
    let info = peer(&request);
    let session = request.session()?;
    let fingerprint = info
        .as_ref()
        .and_then(|p| p.cert_fingerprint.clone())
        .unwrap_or_default();
    if let (Some(admin), Some(info)) = (live_session(session, &fingerprint).await?, info) {
        let principal = Principal {
            user_id: admin.user_id,
            roles: vec![guide_contracts::Role::Admin],
            session_id: Some(admin.session_id),
            device_id: None,
            cert_fingerprint: fingerprint,
            ip: info.ip,
        };
        let _ = auth::logout(&principal).await;
    }
    session.invalidate()?;
    session.flash("flash_ok", "Oturum kapatıldı.");
    Ok(Redirect::to("/admin/login").status(303).into_response())
}

pub async fn missing() -> laravel::Result<Response> {
    Ok(crate::http::middleware::panel::refusal(
        StatusCode::NOT_FOUND,
        "not_found",
        None,
    ))
}
