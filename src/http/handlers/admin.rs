use axum::Json;
use axum::body::Bytes;
use axum::extract::Query;
use axum::http::StatusCode;
use guide_contracts::Role;
use laravel::prelude::*;
use serde_json::Value;

use crate::services::auth::Principal;
use crate::services::health::{self, AuditFilter};
use crate::services::identity::{
    self, DevicePatch, DeviceView, EnrollmentCode, NewEnrollment, NewUser, UserPatch, UserView,
};
use crate::services::ldap::{self, LdapStatus, LdapSyncReport, LdapTestResult};
use crate::services::pki_issuing::{self, IssuingCaStatus};
use crate::services::service_keys::{self, CreatedServiceKey, NewServiceKey, ServiceKeyView};
use crate::services::settings::{self, SettingsPatch, SettingsView};
use crate::services::support::{ApiErr, ApiResult, PageQuery, page_or_list, parse_json, parse_uuid};
use guide_contracts::PendingEnrollmentView;

/// The administrator's browser certificate, not only the role: a stolen device of an administrator
/// must not open the administration.
fn admin(p: &Principal) -> ApiResult<()> {
    p.require(Role::Admin)?;
    if p.device_id.is_some() || p.session_id.is_none() {
        return Err(ApiErr::forbidden("admin_certificate_required"));
    }
    Ok(())
}

pub async fn users(p: Principal, Query(page): Query<PageQuery>) -> ApiResult<Json<Value>> {
    admin(&p)?;
    let (items, next) = identity::list_users_page(&page).await?;
    Ok(Json(page_or_list(&page, items, next)))
}

pub async fn store_user(p: Principal, body: Bytes) -> ApiResult<(StatusCode, Json<UserView>)> {
    admin(&p)?;
    let input: NewUser = parse_json(&body)?;
    Ok((
        StatusCode::CREATED,
        Json(identity::create_user(p.actor(), input).await?),
    ))
}

pub async fn update_user(p: Principal, Params(id): Params<String>, body: Bytes) -> ApiResult<Json<UserView>> {
    admin(&p)?;
    parse_uuid(&id)?;
    let input: UserPatch = parse_json(&body)?;
    Ok(Json(identity::update_user(p.actor(), &id, input).await?))
}

pub async fn revoke_sessions(p: Principal, Params(id): Params<String>) -> ApiResult<StatusCode> {
    admin(&p)?;
    parse_uuid(&id)?;
    identity::revoke_user_sessions(p.actor(), &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn store_enrollment(p: Principal, body: Bytes) -> ApiResult<(StatusCode, Json<EnrollmentCode>)> {
    admin(&p)?;
    let input: NewEnrollment = parse_json(&body)?;
    Ok((
        StatusCode::CREATED,
        Json(identity::create_enrollment(p.actor(), input).await?),
    ))
}

pub async fn devices(p: Principal, Query(page): Query<PageQuery>) -> ApiResult<Json<Value>> {
    admin(&p)?;
    let (items, next) = identity::list_devices_page(&page).await?;
    Ok(Json(page_or_list(&page, items, next)))
}

pub async fn update_device(p: Principal, Params(id): Params<String>, body: Bytes) -> ApiResult<Json<DeviceView>> {
    admin(&p)?;
    parse_uuid(&id)?;
    let input: DevicePatch = parse_json(&body)?;
    Ok(Json(identity::update_device(p.actor(), &id, input).await?))
}

pub async fn service_keys(p: Principal) -> ApiResult<Json<Vec<ServiceKeyView>>> {
    admin(&p)?;
    Ok(Json(service_keys::list().await?))
}

pub async fn store_service_key(p: Principal, body: Bytes) -> ApiResult<(StatusCode, Json<CreatedServiceKey>)> {
    admin(&p)?;
    let input: NewServiceKey = parse_json(&body)?;
    Ok((StatusCode::CREATED, Json(service_keys::create(p.actor(), input).await?)))
}

pub async fn destroy_service_key(p: Principal, Params(id): Params<String>) -> ApiResult<StatusCode> {
    admin(&p)?;
    parse_uuid(&id)?;
    service_keys::revoke(p.actor(), &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn settings(p: Principal) -> ApiResult<Json<SettingsView>> {
    admin(&p)?;
    Ok(Json(settings::current().await?.view()))
}

pub async fn update_settings(p: Principal, body: Bytes) -> ApiResult<Json<SettingsView>> {
    admin(&p)?;
    let input: SettingsPatch = parse_json(&body)?;
    Ok(Json(settings::update(p.actor(), input).await?))
}

pub async fn dashboard(p: Principal) -> ApiResult<Json<Value>> {
    admin(&p)?;
    Ok(Json(health::dashboard().await?))
}

pub async fn audit(p: Principal, Query(filter): Query<AuditFilter>) -> ApiResult<Json<Value>> {
    admin(&p)?;
    Ok(Json(health::audit(filter).await?))
}

pub async fn ldap_status(p: Principal) -> ApiResult<Json<LdapStatus>> {
    admin(&p)?;
    Ok(Json(ldap::status().await))
}

pub async fn ldap_test(p: Principal) -> ApiResult<Json<LdapTestResult>> {
    admin(&p)?;
    Ok(Json(ldap::test_connection().await?))
}

pub async fn ldap_sync(p: Principal) -> ApiResult<Json<LdapSyncReport>> {
    admin(&p)?;
    Ok(Json(ldap::sync().await?))
}

pub async fn pending_enrollments(p: Principal) -> ApiResult<Json<Vec<PendingEnrollmentView>>> {
    admin(&p)?;
    Ok(Json(identity::pending_enrollments().await?))
}

pub async fn issuing_ca(p: Principal) -> ApiResult<Json<IssuingCaStatus>> {
    admin(&p)?;
    Ok(Json(pki_issuing::issuing_status().await))
}
