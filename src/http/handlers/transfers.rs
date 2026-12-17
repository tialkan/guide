use axum::Json;
use axum::body::Bytes;
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use guide_contracts::{
    CreateTransferRequest, LeaseRequest, LeaseView, Receipt, RejectRequest, RouteRequest, TransferView, VersionRequest,
};
use laravel::prelude::*;

use crate::services::auth::Principal;
use crate::services::support::{ApiErr, ApiResult, PageQuery, page_or_list, parse_json, parse_uuid};
use crate::transfers::{self, ListFilter, Party, ReceiptView};

pub const LEASE_HEADER: &str = guide_contracts::LEASE_ID_HEADER;

pub async fn index(
    principal: Principal,
    Query(filter): Query<ListFilter>,
    Query(page): Query<PageQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let (items, next) = transfers::list(&principal, filter, &page).await?;
    Ok(Json(page_or_list(&page, items, next)))
}

pub async fn store(principal: Principal, headers: HeaderMap, body: Bytes) -> ApiResult<Response> {
    let input: CreateTransferRequest = parse_json(&body)?;
    let key = headers
        .get("idempotency-key")
        .map(|v| {
            v.to_str()
                .map(str::to_string)
                .map_err(|_| ApiErr::bad_request("invalid_idempotency_key"))
        })
        .transpose()?;
    let (status, body) = transfers::create(&principal, input, key).await?;
    Ok((status, Json(body)).into_response())
}

pub async fn show(principal: Principal, Params(id): Params<String>) -> ApiResult<Json<TransferView>> {
    parse_uuid(&id)?;
    Ok(Json(transfers::show(&principal, &id).await?))
}

pub async fn put_envelope(
    principal: Principal,
    Params(id): Params<String>,
    body: Bytes,
) -> ApiResult<Json<TransferView>> {
    parse_uuid(&id)?;
    Ok(Json(transfers::put_envelope(&principal, &id, &body).await?))
}

pub async fn show_envelope(principal: Principal, Params(id): Params<String>) -> ApiResult<Json<serde_json::Value>> {
    parse_uuid(&id)?;
    Ok(Json(transfers::envelope(&principal, &id).await?))
}

pub async fn route(
    principal: Principal,
    Params(id): Params<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<TransferView>> {
    parse_uuid(&id)?;
    let input: RouteRequest = parse_json(&body)?;
    if_match(&headers, input.expected_version)?;
    Ok(Json(transfers::change_route(&principal, &id, input).await?))
}

pub async fn lease(principal: Principal, Params(id): Params<String>, body: Bytes) -> ApiResult<Json<LeaseView>> {
    parse_uuid(&id)?;
    let input: LeaseRequest = parse_json(&body)?;
    Ok(Json(transfers::lease(&principal, &id, input).await?))
}

pub async fn put_chunk(
    principal: Principal,
    Params((id, n)): Params<(String, u64)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    parse_uuid(&id)?;
    let length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    transfers::put_chunk(&principal, &id, n, length, &body).await
}

pub async fn show_chunk(
    principal: Principal,
    Params((id, n)): Params<(String, u64)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    parse_uuid(&id)?;
    let lease = headers.get(LEASE_HEADER).and_then(|v| v.to_str().ok());
    let bytes = transfers::get_chunk(&principal, &id, n, lease).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        axum::body::Body::from(bytes),
    )
        .into_response())
}

pub async fn commit(
    principal: Principal,
    Params(id): Params<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<TransferView>> {
    parse_uuid(&id)?;
    let input: VersionRequest = parse_json(&body)?;
    if_match(&headers, input.expected_version)?;
    Ok(Json(transfers::commit(&principal, &id, input.expected_version).await?))
}

pub async fn store_receipt(
    principal: Principal,
    Params(id): Params<String>,
    body: Bytes,
) -> ApiResult<Json<ReceiptView>> {
    parse_uuid(&id)?;
    let input: Receipt = parse_json(&body)?;
    Ok(Json(transfers::post_receipt(&principal, &id, input).await?))
}

pub async fn show_receipt(principal: Principal, Params(id): Params<String>) -> ApiResult<Json<ReceiptView>> {
    parse_uuid(&id)?;
    Ok(Json(transfers::get_receipt(&principal, &id).await?))
}

pub async fn cancel(principal: Principal, Params(id): Params<String>, body: Bytes) -> ApiResult<Json<TransferView>> {
    parse_uuid(&id)?;
    let input: VersionRequest = parse_json(&body)?;
    Ok(Json(
        transfers::cancel(&principal, &id, input.expected_version, Party::Sender, None).await?,
    ))
}

pub async fn reject(principal: Principal, Params(id): Params<String>, body: Bytes) -> ApiResult<Json<TransferView>> {
    parse_uuid(&id)?;
    let input: RejectRequest = parse_json(&body)?;
    Ok(Json(
        transfers::cancel(&principal, &id, input.expected_version, Party::Recipient, input.reason).await?,
    ))
}

/// `If-Match: "<version>"`, when sent, must agree with the body's expectedVersion.
fn if_match(headers: &HeaderMap, expected: u64) -> ApiResult<()> {
    match headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) {
        Some(value) if value.trim_matches('"').parse::<u64>().ok() != Some(expected) => {
            Err(ApiErr::conflict("version_conflict"))
        }
        _ => Ok(()),
    }
}
