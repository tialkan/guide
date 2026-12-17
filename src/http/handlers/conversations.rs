use axum::Json;
use axum::body::Bytes;
use axum::http::StatusCode;
use guide_contracts::{ConversationDevices, ConversationView};
use laravel::prelude::*;

use crate::services::auth::Principal;
use crate::services::messaging;
use crate::services::support::ApiResult;

pub async fn index(principal: Principal) -> ApiResult<Json<Vec<ConversationView>>> {
    Ok(Json(messaging::list(&principal).await?))
}

pub async fn store(principal: Principal, body: Bytes) -> ApiResult<(StatusCode, Json<ConversationView>)> {
    let (created, view) = messaging::create(&principal, &body).await?;
    Ok((if created { StatusCode::CREATED } else { StatusCode::OK }, Json(view)))
}

pub async fn show(principal: Principal, Params(id): Params<String>) -> ApiResult<Json<ConversationView>> {
    Ok(Json(messaging::show(&principal, &id).await?))
}

pub async fn update_members(
    principal: Principal,
    Params(id): Params<String>,
    body: Bytes,
) -> ApiResult<Json<ConversationView>> {
    Ok(Json(messaging::update_members(&principal, &id, &body).await?))
}

pub async fn leave(principal: Principal, Params(id): Params<String>) -> ApiResult<StatusCode> {
    messaging::leave(&principal, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn devices(principal: Principal, Params(id): Params<String>) -> ApiResult<Json<ConversationDevices>> {
    Ok(Json(messaging::devices(&principal, &id).await?))
}
