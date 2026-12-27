use axum::Json;
use axum::extract::WebSocketUpgrade;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use guide_contracts::Role;
use serde_json::{Value, json};

use crate::services::auth::{Peer, Principal};
use crate::services::health;
use crate::services::support::{ApiErr, ApiResult};

pub async fn not_found() -> ApiErr {
    ApiErr::not_found()
}

pub async fn live() -> Json<Value> {
    Json(json!({"status": "live"}))
}

/// Readiness reveals internal state, so it is limited to the allowed networks (F-25); no
/// client certificate is needed (local probes).
pub async fn ready(_peer: Peer) -> Response {
    let (ok, body) = health::ready().await;
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body)).into_response()
}

pub async fn metrics(p: Principal) -> ApiResult<Json<Value>> {
    p.require(Role::Service)?;
    Ok(Json(health::metrics().await?))
}

/// GET /api/v1/ws — WebSocket upgrade, authorized like any API call.
pub async fn ws(peer: Peer, headers: HeaderMap, upgrade: WebSocketUpgrade) -> ApiResult<Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ApiErr::unauthorized("missing_token"))?
        .to_string();
    let principal = crate::services::auth::authorize(&peer, &token).await?;
    if principal.has(Role::Service) {
        return Err(ApiErr::forbidden("forbidden"));
    }
    if crate::signaling::hub().user_connections(&principal.user_id) >= crate::signaling::MAX_CONNECTIONS_PER_USER {
        return Err(ApiErr::new(
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "too_many_connections",
        ));
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    // The upgrade callback runs outside the request context, so a context-carrying task owns the socket...
    laravel::task::spawn(async move {
        if let Ok(socket) = rx.await {
            crate::signaling::run(socket, principal, peer.0).await;
        }
    });
    Ok(upgrade
        .max_message_size(guide_contracts::MAX_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            let _ = tx.send(socket);
        })
        .into_response())
}
