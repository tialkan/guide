use axum::Json;
use axum::body::Bytes;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use guide_contracts::{
    CertificateRecoverRequest, CertificateRenewRequest, ChallengeView, DirectoryEntry, EnrollRequest, EnrollmentStatus,
    KeyRotationView, POLL_SECRET_HEADER, RotateKeyRequest,
};
use laravel::prelude::*;

use crate::services::auth::{Peer, Principal};
use crate::services::identity::{self, EnrollResult};
use crate::services::support::{ApiErr, ApiResult, parse_json};

pub async fn challenge(peer: Peer) -> ApiResult<(StatusCode, Json<ChallengeView>)> {
    Ok((StatusCode::CREATED, Json(identity::challenge(&peer).await?)))
}

pub async fn enroll(peer: Peer, body: Bytes) -> ApiResult<(StatusCode, Json<EnrollResult>)> {
    let input: EnrollRequest = parse_json(&body)?;
    Ok((StatusCode::ACCEPTED, Json(identity::enroll(&peer, input).await?)))
}

pub async fn directory(principal: Principal) -> ApiResult<Json<Vec<DirectoryEntry>>> {
    Ok(Json(identity::directory(&principal).await?))
}

pub async fn key(
    principal: Principal,
    Params((device, version)): Params<(String, i64)>,
) -> ApiResult<Json<DirectoryEntry>> {
    if device.parse::<uuid::Uuid>().is_err() {
        return Err(ApiErr::not_found());
    }
    Ok(Json(identity::device_key(&principal, &device, version).await?))
}

pub async fn rotate_key(principal: Principal, body: Bytes) -> ApiResult<(StatusCode, Json<KeyRotationView>)> {
    let input: RotateKeyRequest = parse_json(&body)?;
    Ok((
        StatusCode::CREATED,
        Json(identity::rotate_key(&principal, input).await?),
    ))
}

/// ADR 0005 step 9: poll a CSR enrollment (no client certificate; poll secret in a header).
pub async fn enrollment(
    peer: Peer,
    Params(id): Params<String>,
    headers: HeaderMap,
) -> ApiResult<Json<EnrollmentStatus>> {
    let secret = headers
        .get(POLL_SECRET_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if id.parse::<uuid::Uuid>().is_err() || secret.is_empty() {
        return Err(ApiErr::not_found());
    }
    Ok(Json(identity::enrollment_status(&peer, &id, secret).await?))
}

/// ADR 0005: renew the calling device's certificate over its mTLS session.
pub async fn renew_certificate(principal: Principal, body: Bytes) -> ApiResult<(StatusCode, Json<EnrollmentStatus>)> {
    let input: CertificateRenewRequest = parse_json(&body)?;
    Ok((
        StatusCode::CREATED,
        Json(identity::renew_certificate(&principal, input).await?),
    ))
}

/// ADR 0008: fetch a renewal whose response was lost (no client certificate needed).
pub async fn recover_certificate(peer: Peer, body: Bytes) -> ApiResult<Json<EnrollmentStatus>> {
    let input: CertificateRecoverRequest = parse_json(&body)?;
    Ok(Json(identity::recover_renewal(&peer, input).await?))
}

/// The issuing CA's CRL (PEM). Public within the allowed networks.
pub async fn crl(_peer: Peer) -> ApiResult<([(axum::http::header::HeaderName, &'static str); 2], String)> {
    let crl = crate::services::pki_issuing::current_crl().await?;
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "application/x-pem-file"),
            (axum::http::header::CACHE_CONTROL, "no-cache"),
        ],
        crl,
    ))
}
