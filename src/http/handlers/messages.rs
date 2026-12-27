use axum::Json;
use axum::body::Bytes;
use axum::extract::Query;
use axum::http::StatusCode;
use guide_contracts::{ConversationReceipts, MessagePage, MessageView};
use laravel::prelude::*;

use crate::services::auth::Principal;
use crate::services::messaging::{self, PageQuery};
use crate::services::support::ApiResult;

pub async fn index(
    principal: Principal,
    Params(id): Params<String>,
    Query(query): Query<PageQuery>,
) -> ApiResult<Json<MessagePage>> {
    Ok(Json(messaging::page(&principal, &id, query).await?))
}

pub async fn store(
    principal: Principal,
    Params(id): Params<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<MessageView>)> {
    let (created, view) = messaging::store(&principal, &id, &body).await?;
    Ok((if created { StatusCode::CREATED } else { StatusCode::OK }, Json(view)))
}

pub async fn pending(principal: Principal, Query(query): Query<PageQuery>) -> ApiResult<Json<Vec<MessageView>>> {
    Ok(Json(messaging::pending(&principal, query.after.as_deref()).await?))
}

pub async fn ack(principal: Principal, body: Bytes) -> ApiResult<StatusCode> {
    messaging::ack(&principal, &body).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn read(principal: Principal, body: Bytes) -> ApiResult<StatusCode> {
    messaging::read(&principal, &body).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn receipts(principal: Principal, Params(id): Params<String>) -> ApiResult<Json<ConversationReceipts>> {
    Ok(Json(messaging::receipts(&principal, &id).await?))
}
