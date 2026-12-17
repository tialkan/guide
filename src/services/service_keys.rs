//! `metrics:read` service keys: shown once, stored as a hash, expiring, revocable, bound to a
//! client certificate, never a substitute for a human session.

use std::net::IpAddr;

use guide_contracts::Role;
pub use guide_contracts::{CreatedServiceKey, NewServiceKey, ServiceKeyView};
use laravel::db;

use super::audit::{self, Event};
use super::auth::Principal;
use super::support::{ApiErr, ApiResult, b64, fail, iso, new_id, now_ms, random_bytes, sha256_b64, tx};

#[derive(db::FromRow)]
struct ServiceKeyRow {
    pub id: String,
    pub name: String,
    pub scope: String,
    pub cert_fingerprint: Option<String>,
    pub created_by: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}

pub async fn list() -> ApiResult<Vec<ServiceKeyView>> {
    Ok(db::query!("SELECT id, name, scope, cert_fingerprint, created_by, created_at, expires_at, revoked_at FROM service_keys ORDER BY created_at")
        .select_as::<ServiceKeyRow>()
        .await?
        .into_iter()
        .map(|r| ServiceKeyView {
            id: r.id,
            name: r.name,
            scope: r.scope,
            cert_fingerprint: r.cert_fingerprint,
            created_by: r.created_by,
            created_at: r.created_at,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
        })
        .collect())
}

pub async fn create(actor: &str, input: NewServiceKey) -> ApiResult<CreatedServiceKey> {
    if input.name.trim().is_empty() || input.cert_fingerprint.len() != 43 {
        return Err(ApiErr::bad_request("invalid_request"));
    }
    let days = input.ttl_days.unwrap_or(90).clamp(1, 365);
    let id = new_id();
    let secret = format!("gsk_{}", b64(&random_bytes::<32>()));
    let hash = sha256_b64(secret.as_bytes());
    let now = now_ms();
    let expires = now + days * 86_400_000;
    tx(async |_| {
        db::query!(
            "INSERT INTO service_keys (id, name, key_hash, scope, cert_fingerprint, created_by, created_at, expires_at)
             VALUES ({id}, {input.name}, {hash}, 'metrics:read', {input.cert_fingerprint}, {actor}, {now}, {expires})"
        )
        .insert()
        .await?;
        audit::append(Event::new("admin.service_key.create").actor(actor)).await?;
        Ok(())
    })
    .await?;
    Ok(CreatedServiceKey {
        id,
        secret,
        expires_at: iso(expires),
    })
}

pub async fn revoke(actor: &str, id: &str) -> ApiResult<()> {
    let now = now_ms();
    tx(async |_| {
        let changed = db::query!("UPDATE service_keys SET revoked_at = {now} WHERE id = {id} AND revoked_at IS NULL")
            .update()
            .await?;
        if changed != 1 {
            return fail(ApiErr::not_found());
        }
        audit::append(Event::new("admin.service_key.revoke").actor(actor)).await?;
        Ok(())
    })
    .await
}

pub async fn authorize(token: &str, fingerprint: &str, ip: IpAddr) -> ApiResult<Principal> {
    let hash = sha256_b64(token.as_bytes());
    let row = db::query!("SELECT id, name, scope, cert_fingerprint, created_by, created_at, expires_at, revoked_at FROM service_keys WHERE key_hash = {hash}")
        .select_one_as::<ServiceKeyRow>()
        .await?
        .ok_or(ApiErr::unauthorized("invalid_token"))?;
    if row.revoked_at.is_some() || row.expires_at <= now_ms() {
        return Err(ApiErr::unauthorized("key_revoked"));
    }
    if row.cert_fingerprint.as_deref() != Some(fingerprint) {
        return Err(ApiErr::unauthorized("certificate_mismatch"));
    }
    Ok(Principal {
        user_id: row.id,
        roles: vec![Role::Service],
        session_id: None,
        device_id: None,
        cert_fingerprint: fingerprint.into(),
        ip,
    })
}
