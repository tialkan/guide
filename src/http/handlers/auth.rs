use axum::Json;
use axum::body::Bytes;
use axum::http::StatusCode;
use guide_contracts::{LoginRequest, MeView, ReadReceiptsSetting, RefreshRequest, TokenPair};

use crate::services::auth::{self, Peer, Principal};
use crate::services::identity;
use crate::services::support::{ApiResult, parse_json};

pub async fn login(peer: Peer, body: Bytes) -> ApiResult<Json<TokenPair>> {
    let input: LoginRequest = parse_json(&body)?;
    Ok(Json(auth::login(&peer, &input.username, &input.password).await?))
}

pub async fn refresh(peer: Peer, body: Bytes) -> ApiResult<Json<TokenPair>> {
    let input: RefreshRequest = parse_json(&body)?;
    Ok(Json(auth::refresh(&peer, &input.refresh_token).await?))
}

pub async fn logout(principal: Principal) -> ApiResult<StatusCode> {
    auth::logout(&principal).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn me(principal: Principal) -> ApiResult<Json<MeView>> {
    Ok(Json(identity::me(&principal).await?))
}

pub async fn update_preferences(principal: Principal, body: Bytes) -> ApiResult<Json<ReadReceiptsSetting>> {
    Ok(Json(identity::update_preferences(&principal, &body).await?))
}
