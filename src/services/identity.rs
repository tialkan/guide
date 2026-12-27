//! Users, enrollment codes, device enrollment/approval/revocation and the key directory.

use std::collections::HashSet;

use guide_contracts::{
    CertificateRecoverRequest, CertificateRenewRequest, ChallengeView, DirectoryEntry, EnrollRequest, EnrollmentState,
    EnrollmentStatus, KeyRotationView, MeView, PendingEnrollmentView, PreferencesPatch, ReadReceiptsSetting, Role,
    RotateKeyRequest,
};
pub use guide_contracts::{
    DevicePatch, DeviceView, EnrollResult, EnrollmentCode, NewEnrollment, NewUser, UserPatch, UserView,
};
use laravel::db;
use uuid::Uuid;

use super::audit::{self, Event};
use super::auth::{self, Peer, Principal, UserRow};
use super::support::{
    ApiErr, ApiResult, PageQuery, b64, fail, iso, new_id, now_ms, parse_json, random_bytes, sha256_b64, tx,
};

pub const ENROLL_CODE_TTL_MS: i64 = 15 * 60 * 1000;
pub const CHALLENGE_TTL_MS: i64 = 2 * 60 * 1000;

// ---------------------------------------------------------------- users

pub fn user_view(row: &UserRow) -> UserView {
    UserView {
        id: row.id.clone(),
        username: row.username.clone(),
        display_name: row.display_name.clone(),
        roles: row.roles(),
        status: row.status.clone(),
    }
}

fn valid_username(name: &str) -> bool {
    (3..=64).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

fn valid_roles(roles: &[Role]) -> bool {
    !roles.is_empty() && !roles.contains(&Role::Service)
}

/// Create the first administrator. Refuses when any active administrator exists.
pub async fn create_first_admin(
    username: &str,
    display_name: &str,
    password: String,
    admin_cert: Option<String>,
) -> ApiResult<String> {
    if !valid_username(username) {
        return Err(ApiErr::bad_request("invalid_username"));
    }
    let hash = auth::hash_password(password).await?;
    let id = new_id();
    let roles = serde_json::to_string(&[Role::Admin, Role::User]).unwrap();
    let now = now_ms();
    tx(async |_| {
        if active_admins().await? > 0 {
            return fail(ApiErr::conflict("admin_exists"));
        }
        db::query!(
            "INSERT INTO users (id, username, display_name, password_hash, roles, status, admin_cert_fingerprint, created_at, updated_at)
             VALUES ({id}, {username}, {display_name}, {hash}, {roles}, 'ACTIVE', {admin_cert}, {now}, {now})"
        )
        .insert()
        .await?;
        audit::append(Event::new("admin.bootstrap").actor(id.as_str())).await?;
        Ok(())
    })
    .await?;
    Ok(id)
}

/// Local console only (`admin:set-cert`): replace an administrator's browser certificate
/// fingerprint. Ends the administrator's sessions so the old certificate stops working at once.
/// `not_after` (Unix ms) is the end of the certificate, if the caller has it.
pub async fn set_admin_cert(username: &str, fingerprint: &str, not_after: Option<i64>) -> ApiResult<String> {
    if fingerprint.len() != 43
        || !fingerprint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ApiErr::bad_request("invalid_fingerprint"));
    }
    let now = now_ms();
    let id = tx(async |_| {
        let Some(user) = auth::find_user_by_name(username).await? else {
            return fail(ApiErr::not_found());
        };
        if !user.roles().contains(&Role::Admin) {
            return fail(ApiErr::conflict("not_admin"));
        }
        let taken =
            db::query!("SELECT COUNT(*) FROM users WHERE admin_cert_fingerprint = {fingerprint} AND id != {user.id}")
                .scalar::<i64>()
                .await?
                .unwrap_or(0);
        if taken > 0 {
            return fail(ApiErr::conflict("certificate_in_use"));
        }
        db::query!(
            "UPDATE users SET admin_cert_fingerprint = {fingerprint}, admin_cert_not_after = {not_after}, updated_at = {now}
             WHERE id = {user.id}"
        )
        .update()
        .await?;
        end_user_sessions(&user.id, "USER_CHANGED").await?;
        audit::append(
            Event::new("admin.user.set_cert")
                .actor("console")
                .reason(Some(user.id.as_str())),
        )
        .await?;
        Ok(user.id.clone())
    })
    .await?;
    crate::signaling::hub().close_user(&id, "USER_CHANGED");
    Ok(id)
}

/// Keep the end of an administrator's browser certificate for the expiry warning.
pub async fn keep_admin_cert_end(user: &str, fingerprint: &str, not_after: Option<i64>) -> laravel::Result<()> {
    if let Some(end) = not_after {
        db::query!(
            "UPDATE users SET admin_cert_not_after = {end}
             WHERE id = {user} AND admin_cert_fingerprint = {fingerprint} AND admin_cert_not_after IS NOT {end}"
        )
        .update()
        .await?;
    }
    Ok(())
}

/// Local console only (`admin:set-password`): a new password for an administrator who lost it.
/// Ends their sessions and clears login throttling.
pub async fn set_admin_password(username: &str, password: String) -> ApiResult<String> {
    let hash = auth::hash_password(password).await?;
    let now = now_ms();
    let id = tx(async |_| {
        let Some(user) = auth::find_user_by_name(username).await? else {
            return fail(ApiErr::not_found());
        };
        if user.auth_source == "ldap" {
            return fail(ApiErr::conflict("ldap_managed"));
        }
        if !user.roles().contains(&Role::Admin) {
            return fail(ApiErr::conflict("not_admin"));
        }
        db::query!("UPDATE users SET password_hash = {hash}, updated_at = {now} WHERE id = {user.id}")
            .update()
            .await?;
        end_user_sessions(&user.id, "USER_CHANGED").await?;
        auth::clear_lockout(&user).await?;
        audit::append(
            Event::new("admin.user.set_password")
                .actor("console")
                .reason(Some(user.id.as_str())),
        )
        .await?;
        Ok(user.id.clone())
    })
    .await?;
    crate::signaling::hub().close_user(&id, "USER_CHANGED");
    Ok(id)
}

pub async fn active_admins() -> laravel::Result<i64> {
    Ok(
        db::query!("SELECT COUNT(*) FROM users WHERE status = 'ACTIVE' AND roles LIKE '%\"ADMIN\"%'")
            .scalar::<i64>()
            .await?
            .unwrap_or(0),
    )
}

pub async fn list_users() -> ApiResult<Vec<UserView>> {
    Ok(list_users_page(&PageQuery::default()).await?.0)
}

/// Keyset page by username (F-15); unpaged: every user, as before.
pub async fn list_users_page(page: &PageQuery) -> ApiResult<(Vec<UserView>, Option<String>)> {
    let limit = if page.paged() { page.limit() } else { i64::MAX - 1 };
    let (after, fetch) = (page.cursor.clone(), limit.saturating_add(1));
    let mut rows = db::query!(
        "SELECT id, username, display_name, password_hash, roles, status, failed_logins, locked_until, admin_cert_fingerprint,
                auth_source, ldap_guid
         FROM users WHERE ({after} IS NULL OR username > {after}) ORDER BY username LIMIT {fetch}"
    )
    .select_as::<UserRow>()
    .await?;
    let next = (rows.len() as i64 > limit).then(|| {
        rows.truncate(limit as usize);
        rows.last().map(|u| u.username.clone())
    });
    Ok((rows.iter().map(user_view).collect(), next.flatten()))
}

pub async fn create_user(actor: &str, input: NewUser) -> ApiResult<UserView> {
    if !valid_username(&input.username) || input.display_name.trim().is_empty() {
        return Err(ApiErr::bad_request("invalid_request").field("username", "3-64 [A-Za-z0-9._-]"));
    }
    if !valid_roles(&input.roles) {
        return Err(ApiErr::bad_request("invalid_roles"));
    }
    let hash = auth::hash_password(input.password.clone()).await?;
    let id = new_id();
    let roles = serde_json::to_string(&input.roles).unwrap();
    let now = now_ms();
    tx(async |_| {
        let taken = db::query!("SELECT COUNT(*) FROM users WHERE username = {input.username}")
            .scalar::<i64>()
            .await?
            .unwrap_or(0);
        if taken > 0 {
            return fail(ApiErr::conflict("username_taken"));
        }
        db::query!(
            "INSERT INTO users (id, username, display_name, password_hash, roles, status, created_at, updated_at)
             VALUES ({id}, {input.username}, {input.display_name}, {hash}, {roles}, 'ACTIVE', {now}, {now})"
        )
        .insert()
        .await?;
        audit::append(Event::new("admin.user.create").actor(actor).reason(Some(id.as_str()))).await?;
        Ok(())
    })
    .await?;
    let user = auth::find_user(&id).await?.ok_or(ApiErr::internal())?;
    Ok(user_view(&user))
}

fn same_roles(a: &[Role], b: &[Role]) -> bool {
    [Role::User, Role::Admin]
        .iter()
        .all(|role| a.contains(role) == b.contains(role))
}

/// Edit, lock or re-role a user. Any security-relevant change ends the user's sessions.
pub async fn update_user(actor: &str, id: &str, patch: UserPatch) -> ApiResult<UserView> {
    if let Some(status) = &patch.status
        && !["ACTIVE", "LOCKED", "DISABLED"].contains(&status.as_str())
    {
        return Err(ApiErr::bad_request("invalid_status"));
    }
    if patch.roles.as_ref().is_some_and(|r| !valid_roles(r)) {
        return Err(ApiErr::bad_request("invalid_roles"));
    }
    let hash = match patch.password.clone() {
        Some(password) => Some(auth::hash_password(password).await?),
        None => None,
    };
    let security_change =
        patch.roles.is_some() || patch.status.as_deref().is_some_and(|s| s != "ACTIVE") || hash.is_some();
    let now = now_ms();
    tx(async |_| {
        let Some(user) = auth::find_user(id).await? else { return fail(ApiErr::not_found()) };
        // ADR 0005: password, roles and name of a directory account come from the directory; a
        // change here would last only until the next sync.
        if user.auth_source == "ldap"
            && (hash.is_some()
                || patch.roles.as_ref().is_some_and(|r| !same_roles(r, &user.roles()))
                || patch.display_name.as_ref().is_some_and(|n| *n != user.display_name))
        {
            return fail(ApiErr::conflict("ldap_managed"));
        }
        let roles = patch.roles.clone().unwrap_or_else(|| user.roles());
        let status = patch.status.clone().unwrap_or(user.status.clone());
        let was_admin = user.status == "ACTIVE" && user.roles().contains(&Role::Admin);
        let stays_admin = status == "ACTIVE" && roles.contains(&Role::Admin);
        if was_admin && !stays_admin && active_admins().await? <= 1 {
            return fail(ApiErr::conflict("last_admin"));
        }
        // ADR 0005: a local administrator always remains for recovery, whatever LDAP grants.
        if was_admin && !stays_admin && user.auth_source == "local" && super::ldap::local_admins().await? <= 1 {
            return fail(ApiErr::conflict("last_local_admin"));
        }
        let display = patch.display_name.clone().unwrap_or(user.display_name.clone());
        if let Some(group) = &patch.directory_group {
            let group = Some(group.trim().to_lowercase()).filter(|g| !g.is_empty());
            db::query!("UPDATE users SET directory_group = {group} WHERE id = {id}").update().await?;
        }
        let roles_text = serde_json::to_string(&roles).unwrap();
        let password = hash.clone().unwrap_or(user.password_hash.clone());
        db::query!(
            "UPDATE users SET display_name = {display}, roles = {roles_text}, status = {status}, password_hash = {password},
             failed_logins = 0, locked_until = NULL, updated_at = {now} WHERE id = {id}"
        )
        .update()
        .await?;
        // The administrator's decision replaces the directory's: a sync no longer opens the account.
        if patch.status.is_some() {
            db::query!("UPDATE users SET disabled_by = NULL WHERE id = {id}").update().await?;
        }
        if security_change {
            end_user_sessions(id, "USER_CHANGED").await?;
        }
        // F-17: a locked or disabled user's open transfers stop like a revoked device's.
        if status != "ACTIVE" {
            let devices = db::query!("SELECT id FROM devices WHERE user_id = {id}").select_as::<String>().await?;
            for device in devices {
                crate::transfers::fail_open_for_device(&device, "USER_LOCKED").await?;
            }
        }
        // An administrator edit also clears login throttling for this account.
        auth::clear_lockout(&user).await?;
        audit::append(Event::new("admin.user.update").actor(actor).reason(Some(id))).await?;
        Ok(())
    })
    .await?;
    if security_change {
        crate::signaling::hub().close_user(id, "USER_CHANGED");
        crate::transfers::flush_notifications().await;
    }
    let user = auth::find_user(id).await?.ok_or(ApiErr::not_found())?;
    Ok(user_view(&user))
}

pub async fn revoke_user_sessions(actor: &str, id: &str) -> ApiResult<()> {
    tx(async |_| {
        if auth::find_user(id).await?.is_none() {
            return fail(ApiErr::not_found());
        }
        end_user_sessions(id, "ADMIN_REVOKED").await?;
        audit::append(Event::new("admin.user.revoke_sessions").actor(actor).reason(Some(id))).await?;
        Ok(())
    })
    .await?;
    crate::signaling::hub().close_user(id, "ADMIN_REVOKED");
    Ok(())
}

async fn end_user_sessions(user: &str, reason: &str) -> laravel::Result<()> {
    let now = now_ms();
    db::query!("UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = {reason} WHERE user_id = {user} AND revoked_at IS NULL")
        .update()
        .await?;
    Ok(())
}

pub async fn me(principal: &Principal) -> ApiResult<MeView> {
    let user = auth::find_user(&principal.user_id)
        .await?
        .ok_or(ApiErr::unauthorized("session_ended"))?;
    let device_status = match &principal.device_id {
        Some(device) => {
            db::query!("SELECT status FROM devices WHERE id = {device}")
                .scalar::<String>()
                .await?
        }
        None => None,
    };
    Ok(MeView {
        user_id: user.id.parse().map_err(|_| ApiErr::internal())?,
        username: user.username.clone(),
        display_name: user.display_name.clone(),
        roles: user.roles(),
        device_id: principal.device_id.as_deref().and_then(|d| d.parse().ok()),
        read_receipts: Some(read_receipts(&user.id).await?),
        p2p_policy: match device_status.as_deref() {
            Some("ACTIVE") => Some(super::settings::current().await?.p2p_policy()),
            _ => None,
        },
        device_status,
    })
}

/// The caller's read-receipt preference and the organisation policy over it.
pub async fn read_receipts(user: &str) -> ApiResult<ReadReceiptsSetting> {
    let enabled = db::query!("SELECT read_receipts FROM users WHERE id = {user}")
        .scalar::<bool>()
        .await?
        .unwrap_or(true);
    Ok(ReadReceiptsSetting {
        enabled,
        organization_enabled: super::settings::current().await?.read_receipts_enabled,
    })
}

/// PATCH /me/preferences. Audited with the new value only (no per-read audit events).
pub async fn update_preferences(principal: &Principal, raw: &[u8]) -> ApiResult<ReadReceiptsSetting> {
    let input: PreferencesPatch = parse_json(raw)?;
    let user = principal.user_id.clone();
    let value = input.read_receipts;
    tx(async |_| {
        db::query!("UPDATE users SET read_receipts = {value} WHERE id = {user}")
            .update()
            .await?;
        audit::append(
            Event::new("user.preferences.update")
                .actor(principal.actor())
                .reason(if value { "readReceipts:on" } else { "readReceipts:off" }),
        )
        .await?;
        Ok(())
    })
    .await?;
    read_receipts(&user).await
}

// ---------------------------------------------------------------- enrollment

const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

pub async fn create_enrollment(actor: &str, input: NewEnrollment) -> ApiResult<EnrollmentCode> {
    let ttl = input
        .ttl_secs
        .map(|s| s.clamp(60, 3600) * 1000)
        .unwrap_or(ENROLL_CODE_TTL_MS);
    let code: String = random_bytes::<12>()
        .iter()
        .map(|b| CODE_ALPHABET[*b as usize % CODE_ALPHABET.len()] as char)
        .collect();
    let hash = sha256_b64(code.as_bytes());
    let (id, user) = (new_id(), input.user_id.to_string());
    let now = now_ms();
    let expires = now + ttl;
    tx(async |_| {
        let Some(row) = auth::find_user(&user).await? else {
            return fail(ApiErr::not_found());
        };
        if row.status != "ACTIVE" || !row.roles().contains(&Role::User) {
            return fail(ApiErr::conflict("user_not_eligible"));
        }
        db::query!(
            "INSERT INTO enrollments (id, user_id, code_hash, expires_at, created_by, created_at)
             VALUES ({id}, {user}, {hash}, {expires}, {actor}, {now})"
        )
        .insert()
        .await?;
        audit::append(
            Event::new("admin.enrollment.create")
                .actor(actor)
                .reason(Some(user.as_str())),
        )
        .await?;
        Ok(())
    })
    .await?;
    Ok(EnrollmentCode {
        enrollment_id: id,
        code,
        expires_at: iso(expires),
    })
}

/// One-time challenge bound to the presenting TLS certificate.
/// Without a client certificate (ADR 0005 CSR enrollment) the challenge is bound to the source
/// address instead, and the proof later binds the CSR.
pub async fn challenge(peer: &Peer) -> ApiResult<ChallengeView> {
    let fingerprint = challenge_binding(peer)?;
    let now = now_ms();
    let since = now - 60_000;
    let recent =
        db::query!("SELECT COUNT(*) FROM challenges WHERE cert_fingerprint = {fingerprint} AND created_at > {since}")
            .scalar::<i64>()
            .await?
            .unwrap_or(0);
    if recent >= 10 {
        return Err(ApiErr::rate_limited());
    }
    let id = Uuid::new_v4();
    let (id_text, value) = (id.to_string(), b64(&random_bytes::<32>()));
    let expires = now + CHALLENGE_TTL_MS;
    db::query!(
        "INSERT INTO challenges (id, challenge, cert_fingerprint, expires_at, created_at)
         VALUES ({id_text}, {value}, {fingerprint}, {expires}, {now})"
    )
    .insert()
    .await?;
    Ok(ChallengeView {
        challenge_id: id,
        challenge: value,
        expires_at: iso(expires),
    })
}

fn challenge_binding(peer: &Peer) -> laravel::Result<String> {
    Ok(match &peer.0.cert_fingerprint {
        Some(fp) => fp.clone(),
        None => format!("nocert:{}", auth::source_ref(&peer.0.ip.to_string())?),
    })
}

/// Every refused enrollment answers the same: whether the code, the user name or the password was
/// wrong is written only to the audit trail.
async fn enrollment_refused(actor: Option<&str>, reason: &str) -> ApiErr {
    let event = Event::new("device.enroll").result("denied").actor(actor).reason(reason);
    match tx(async |_| audit::append(event).await).await {
        Ok(_) => ApiErr::forbidden("invalid_code"),
        Err(error) => error,
    }
}

/// The account a code was issued for, if `username` names it. The directory decides about names it
/// may know in another form; `auth::authenticate` then compares the identity it finds.
async fn code_owner(code_hash: &str, username: &str) -> ApiResult<Result<UserRow, (Option<String>, &'static str)>> {
    let now = now_ms();
    let owner = db::query!(
        "SELECT user_id FROM enrollments WHERE code_hash = {code_hash} AND used_at IS NULL AND expires_at > {now}"
    )
    .scalar::<String>()
    .await?;
    let named = auth::find_user_by_name(username).await?;
    let actor = named.as_ref().map(|u| u.id.clone());
    let Some(owner) = owner else {
        return Ok(Err((actor, "invalid_code")));
    };
    let Some(owner) = auth::find_user(&owner).await? else {
        return Ok(Err((actor, "invalid_code")));
    };
    let same = match &named {
        Some(user) => user.id == owner.id,
        None => owner.auth_source == "ldap",
    };
    Ok(if same {
        Ok(owner)
    } else {
        Err((actor, "invalid_username"))
    })
}

#[derive(db::FromRow)]
struct ChallengeRow {
    challenge: String,
    cert_fingerprint: String,
    expires_at: i64,
    used_at: Option<i64>,
}

/// POST /devices/enroll. Order: proof of possession, challenge (spent, whatever follows), code and
/// user name, password. Without a valid code no password is ever checked, here or in the directory.
/// The code is consumed with the registration; the device waits for administrator approval.
///
/// With `csr` (ADR 0005) no client certificate is needed: the proof binds the CSR fingerprint,
/// the device waits in PENDING with a placeholder certificate binding, and the certificate is
/// issued only when an administrator approves the key fingerprint.
pub async fn enroll(peer: &Peer, input: EnrollRequest) -> ApiResult<EnrollResult> {
    let binding = challenge_binding(peer)?;
    let csr = match input.csr.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(csr) => {
            super::pki_issuing::require_signing()?;
            guide_pki::parse_device_csr(csr).map_err(|_| ApiErr::bad_request("invalid_csr"))?;
            let csr_fingerprint = guide_pki::csr_fingerprint(csr).map_err(|_| ApiErr::bad_request("invalid_csr"))?;
            Some((csr.to_string(), csr_fingerprint))
        }
        None => {
            peer.fingerprint()?;
            None
        }
    };
    let fingerprint = match &csr {
        Some((_, csr_fp)) => csr_fp.clone(),
        None => binding.clone(),
    };
    let challenge_id = input.challenge_id.to_string();
    let row =
        db::query!("SELECT challenge, cert_fingerprint, expires_at, used_at FROM challenges WHERE id = {challenge_id}")
            .select_one_as::<ChallengeRow>()
            .await?
            .ok_or(ApiErr::forbidden("invalid_challenge"))?;
    if row.cert_fingerprint != binding || row.used_at.is_some() || row.expires_at <= now_ms() {
        return Err(ApiErr::forbidden("invalid_challenge"));
    }
    let key_fingerprint = guide_crypto::key_fingerprint(&input.sign_public_key, &input.wrap_public_key)
        .map_err(|_| ApiErr::bad_request("invalid_public_key"))?;
    let message = guide_crypto::enroll_challenge_bytes(&row.challenge, &fingerprint).map_err(|_| ApiErr::internal())?;
    guide_crypto::verify_signature(&input.sign_public_key, &message, &input.challenge_signature)
        .map_err(|_| ApiErr::forbidden("invalid_proof"))?;
    let name = input.device_name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(ApiErr::bad_request("invalid_device_name"));
    }
    let now = now_ms();
    let spent = db::query!(
        "UPDATE challenges SET used_at = {now} WHERE id = {challenge_id} AND used_at IS NULL AND expires_at > {now}"
    )
    .update()
    .await?;
    if spent != 1 {
        return Err(ApiErr::forbidden("invalid_challenge"));
    }
    let code_hash = sha256_b64(input.code.trim().to_uppercase().as_bytes());
    let owner = match code_owner(&code_hash, &input.username).await? {
        Ok(owner) => owner,
        Err((actor, reason)) => return Err(enrollment_refused(actor.as_deref(), reason).await),
    };
    let user = match auth::authenticate(peer, &input.username, &input.password, Some(&owner)).await {
        Ok(user) if user.id != owner.id => {
            return Err(enrollment_refused(Some(&owner.id), "invalid_username").await);
        }
        Ok(user) if !user.roles().contains(&Role::User) => {
            return Err(enrollment_refused(Some(&owner.id), "forbidden").await);
        }
        Ok(user) => user,
        // Throttled or busy says nothing about the password.
        Err(error) if error.retryable => return Err(error),
        Err(error) if error.status.is_server_error() => return Err(error),
        Err(error) => return Err(enrollment_refused(Some(&owner.id), error.code).await),
    };

    let device_id = new_id();
    let now = now_ms();
    // CSR flow: the device has no certificate yet; the placeholder can never equal a real
    // base64url SHA-256 fingerprint.
    let cert_binding = match &csr {
        Some(_) => format!("pending:{device_id}"),
        None => fingerprint.clone(),
    };
    let poll = csr
        .as_ref()
        .map(|_| (new_id(), format!("gps_{}", b64(&random_bytes::<32>()))));
    tx(async |_| {
        let code = db::query!(
            "UPDATE enrollments SET used_at = {now}, device_id = {device_id}
             WHERE code_hash = {code_hash} AND user_id = {user.id} AND used_at IS NULL AND expires_at > {now}"
        )
        .update()
        .await?;
        if code != 1 {
            audit::append(Event::new("device.enroll").result("denied").actor(user.id.as_str()).reason("invalid_code")).await?;
            return Ok(Err(ApiErr::forbidden("invalid_code")));
        }
        let taken = db::query!("SELECT COUNT(*) FROM devices WHERE cert_fingerprint = {cert_binding}").scalar::<i64>().await?.unwrap_or(0);
        if taken > 0 {
            return fail(ApiErr::conflict("certificate_in_use"));
        }
        db::query!(
            "INSERT INTO devices (id, user_id, name, status, cert_fingerprint, current_key_version, created_at)
             VALUES ({device_id}, {user.id}, {name}, 'PENDING', {cert_binding}, 1, {now})"
        )
        .insert()
        .await?;
        if let (Some((csr_pem, csr_fp)), Some((enrollment_id, secret))) = (&csr, &poll) {
            let secret_hash = sha256_b64(secret.as_bytes());
            db::query!(
                "INSERT INTO csr_enrollments (id, device_id, csr_pem, csr_fingerprint, poll_secret_hash, state, created_at, updated_at)
                 VALUES ({enrollment_id}, {device_id}, {csr_pem}, {csr_fp}, {secret_hash}, 'PENDING', {now}, {now})"
            )
            .insert()
            .await?;
        }
        db::query!(
            "INSERT INTO device_keys (device_id, version, sign_public_key, wrap_public_key, fingerprint, created_at)
             VALUES ({device_id}, 1, {input.sign_public_key}, {input.wrap_public_key}, {key_fingerprint}, {now})"
        )
        .insert()
        .await?;
        audit::append(Event::new("device.enroll").actor(user.id.as_str()).device(device_id.as_str())).await?;
        Ok(Ok(()))
    })
    .await??;
    Ok(EnrollResult {
        device_id,
        status: "PENDING".into(),
        key_version: 1,
        key_fingerprint,
        cert_fingerprint: cert_binding,
        enrollment_id: poll.as_ref().map(|(id, _)| id.clone()),
        poll_secret: poll.map(|(_, secret)| secret),
    })
}

#[derive(db::FromRow)]
struct CsrEnrollmentRow {
    poll_secret_hash: String,
    state: String,
    certificate_pem: Option<String>,
    chain_pem: Option<String>,
}

/// Requests without a client certificate that named no known enrollment or renewal, per source
/// address and minute.
const MISSES_PER_MINUTE: u32 = 30;
/// All enrollment polls of one address and minute. An app polls 20 times a minute and a whole
/// institution may wait behind one NAT address, so a poll with the right secret is not a miss.
const POLLS_PER_MINUTE: u32 = 1200;

#[derive(Default)]
struct PollBudget(std::collections::HashMap<std::net::IpAddr, (i64, u32, u32)>);

impl PollBudget {
    fn entry(&mut self, ip: std::net::IpAddr, minute: i64) -> &mut (i64, u32, u32) {
        self.0.retain(|_, (m, ..)| *m == minute);
        self.0.entry(ip).or_insert((minute, 0, 0))
    }

    fn poll(&mut self, ip: std::net::IpAddr, minute: i64) -> bool {
        let (_, polls, misses) = self.entry(ip, minute);
        *polls += 1;
        *polls <= POLLS_PER_MINUTE && *misses < MISSES_PER_MINUTE
    }

    fn miss(&mut self, ip: std::net::IpAddr, minute: i64) {
        self.entry(ip, minute).2 += 1;
    }
}

static POLLS: std::sync::LazyLock<std::sync::Mutex<PollBudget>> = std::sync::LazyLock::new(Default::default);

fn poll_allowed(ip: std::net::IpAddr) -> bool {
    POLLS.lock().unwrap().poll(ip, now_ms() / 60_000)
}

/// The answer for an unknown id or a wrong secret; it counts against the address.
fn poll_missed(ip: std::net::IpAddr) -> ApiErr {
    POLLS.lock().unwrap().miss(ip, now_ms() / 60_000);
    ApiErr::not_found()
}

/// `GET /devices/enrollment/{enrollmentId}` with the one-time poll secret (ADR 0005 step 9).
/// Unknown id and wrong secret answer the same 404.
pub async fn enrollment_status(peer: &Peer, enrollment_id: &str, secret: &str) -> ApiResult<EnrollmentStatus> {
    if !poll_allowed(peer.0.ip) {
        return Err(ApiErr::rate_limited());
    }
    let row = db::query!(
        "SELECT poll_secret_hash, state, certificate_pem, chain_pem FROM csr_enrollments WHERE id = {enrollment_id}"
    )
    .select_one_as::<CsrEnrollmentRow>()
    .await?
    .ok_or_else(|| poll_missed(peer.0.ip))?;
    let given = sha256_b64(secret.as_bytes());
    if !constant_eq(given.as_bytes(), row.poll_secret_hash.as_bytes()) {
        return Err(poll_missed(peer.0.ip));
    }
    let state = match row.state.as_str() {
        "APPROVED" => EnrollmentState::Approved,
        "REJECTED" => EnrollmentState::Rejected,
        _ => EnrollmentState::Pending,
    };
    let approved = state == EnrollmentState::Approved;
    Ok(EnrollmentStatus {
        state,
        certificate_pem: row.certificate_pem.filter(|_| approved),
        chain_pem: row.chain_pem.filter(|_| approved),
    })
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// CSR enrollments waiting for the administrator's fingerprint comparison (panel).
pub async fn pending_enrollments() -> ApiResult<Vec<PendingEnrollmentView>> {
    #[derive(db::FromRow)]
    struct Row {
        enrollment_id: String,
        device_id: String,
        user_id: String,
        username: String,
        device_name: String,
        key_fingerprint: String,
        csr_fingerprint: String,
        created_at: i64,
    }
    let rows = db::query!(
        "SELECT c.id AS enrollment_id, d.id AS device_id, u.id AS user_id, u.username, d.name AS device_name,
                k.fingerprint AS key_fingerprint, c.csr_fingerprint, c.created_at
         FROM csr_enrollments c JOIN devices d ON d.id = c.device_id JOIN users u ON u.id = d.user_id
         JOIN device_keys k ON k.device_id = d.id AND k.version = d.current_key_version
         WHERE c.state = 'PENDING' AND d.status = 'PENDING' ORDER BY c.created_at"
    )
    .select_as::<Row>()
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| PendingEnrollmentView {
            enrollment_id: r.enrollment_id,
            device_id: r.device_id,
            user_id: r.user_id,
            username: r.username,
            device_name: r.device_name,
            key_fingerprint: r.key_fingerprint,
            csr_fingerprint: r.csr_fingerprint,
            created_at: r.created_at,
        })
        .collect())
}

/// `POST /devices/me/certificate` (ADR 0005): an approved device renews its TLS certificate over
/// its current mTLS session. The new certificate replaces the device binding; the previous one,
/// if the edge issued it, is revoked (CRL) and sessions bound to it end.
pub async fn renew_certificate(principal: &Principal, input: CertificateRenewRequest) -> ApiResult<EnrollmentStatus> {
    let device = principal.sender_device()?.to_string();
    let old = principal.cert_fingerprint.clone();
    let ca = super::pki_issuing::require_signing()?;
    guide_pki::parse_device_csr(&input.csr).map_err(|_| ApiErr::bad_request("invalid_csr"))?;
    let csr_fp = guide_pki::csr_fingerprint(&input.csr).map_err(|_| ApiErr::bad_request("invalid_csr"))?;
    let now = now_ms();
    if let Some(renewal) = recent_renewal(&device, &csr_fp, now).await? {
        return Ok(renewal);
    }
    super::pki_issuing::worth_renewing(&ca, &old).await?;
    let issued = tx(async |_| {
        let current = db::query!("SELECT cert_fingerprint FROM devices WHERE id = {device} AND status = 'ACTIVE'")
            .scalar::<String>()
            .await?;
        if current.as_deref() != Some(old.as_str()) {
            return fail(ApiErr::forbidden("device_not_allowed"));
        }
        let issued = super::pki_issuing::issue(&ca, &device, &input.csr).await?;
        db::query!("UPDATE devices SET cert_fingerprint = {issued.fingerprint} WHERE id = {device}").update().await?;
        db::query!(
            "INSERT OR REPLACE INTO certificate_renewals (device_id, csr_fingerprint, cert_fingerprint, certificate_pem, chain_pem, issued_at)
             VALUES ({device}, {csr_fp}, {issued.fingerprint}, {issued.cert_pem}, {ca.chain_pem}, {now})"
        )
        .insert()
        .await?;
        super::pki_issuing::revoke_fingerprint(&old).await?;
        db::query!(
            "UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'CERT_RENEWED'
             WHERE device_id = {device} AND cert_fingerprint = {old} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        audit::append(Event::new("device.certificate.renew").actor(principal.actor()).device(device.as_str())).await?;
        Ok(issued)
    })
    .await?;
    super::pki_issuing::publish_crl().await;
    crate::signaling::hub().close_device(&device, "CERT_RENEWED");
    Ok(EnrollmentStatus {
        state: EnrollmentState::Approved,
        certificate_pem: Some(issued.cert_pem),
        chain_pem: Some(ca.chain_pem.clone()),
    })
}

/// The answer to the renewal of (`device`, `csr_fp`) within the replay window, while its
/// certificate is still the device's current one (ADR 0008): with the chain that signed it, since
/// the issuing CA may have changed.
async fn recent_renewal(device: &str, csr_fp: &str, now: i64) -> ApiResult<Option<EnrollmentStatus>> {
    #[derive(db::FromRow)]
    struct Row {
        certificate_pem: String,
        chain_pem: Option<String>,
    }
    let since = now - guide_contracts::RENEWAL_REPLAY_WINDOW_SECS * 1000;
    let row = db::query!(
        "SELECT r.certificate_pem, r.chain_pem FROM certificate_renewals r JOIN devices d ON d.id = r.device_id
         WHERE r.device_id = {device} AND r.csr_fingerprint = {csr_fp} AND r.issued_at > {since}
           AND d.status = 'ACTIVE' AND d.cert_fingerprint = r.cert_fingerprint"
    )
    .select_one_as::<Row>()
    .await?;
    let Some(row) = row else { return Ok(None) };
    let chain = match row.chain_pem {
        Some(chain) => chain,
        // Issued by an earlier version, minutes before the upgrade: the present CA's chain, if it
        // signed the certificate. A certificate without its chain would only lock the device out.
        None => {
            let ca = super::pki_issuing::require()?;
            let presented = format!("{}{}", row.certificate_pem, ca.chain_pem);
            let signed = ca
                .root_pem()
                .and_then(|root| guide_pki::verify_client_chain(&root, &presented, &[]));
            if signed.is_err() {
                return Ok(None);
            }
            ca.chain_pem
        }
    };
    Ok(Some(EnrollmentStatus {
        state: EnrollmentState::Approved,
        certificate_pem: Some(row.certificate_pem),
        chain_pem: Some(chain),
    }))
}

/// `POST /devices/certificate/recover` (ADR 0008): a device whose renewal response was lost
/// proves possession of its current signing key over the CSR fingerprint and gets the same
/// certificate back, without a client certificate (the old one is already revoked). Only within
/// the replay window and only while that certificate is still the device's; otherwise the same
/// 404 for every failure.
pub async fn recover_renewal(peer: &Peer, input: CertificateRecoverRequest) -> ApiResult<EnrollmentStatus> {
    if !poll_allowed(peer.0.ip) {
        return Err(ApiErr::rate_limited());
    }
    // Checking a signature is work: every request counts, not only the refused ones.
    poll_missed(peer.0.ip);
    let csr_fp = guide_pki::csr_fingerprint(&input.csr).map_err(|_| ApiErr::not_found())?;
    let device = input.device_id.to_string();
    let version = db::query!("SELECT current_key_version FROM devices WHERE id = {device} AND status = 'ACTIVE'")
        .scalar::<i64>()
        .await?
        .ok_or(ApiErr::not_found())?;
    let key = sign_public_key(&device, version).await?.ok_or(ApiErr::not_found())?;
    guide_crypto::verify_signature(
        &key,
        &guide_contracts::renewal_recover_bytes(input.device_id, &csr_fp),
        &input.signature,
    )
    .map_err(|_| ApiErr::not_found())?;
    let renewal = recent_renewal(&device, &csr_fp, now_ms())
        .await?
        .ok_or(ApiErr::not_found())?;
    tx(async |_| {
        audit::append(Event::new("device.certificate.recover").device(device.as_str())).await?;
        Ok(())
    })
    .await?;
    Ok(renewal)
}

/// POST /devices/me/keys: the calling approved device publishes a new key version, proving
/// possession of the new signing key over a fresh challenge bound to its TLS certificate.
/// Older versions stay published (`/devices/{id}/keys/{v}`), so transfers and receipts pinned
/// to them still verify; new transfers and messages use the new version (section 4.2).
pub async fn rotate_key(principal: &Principal, input: RotateKeyRequest) -> ApiResult<KeyRotationView> {
    let device = principal.sender_device()?.to_string();
    let fingerprint = principal.cert_fingerprint.clone();
    let challenge_id = input.challenge_id.to_string();
    let row =
        db::query!("SELECT challenge, cert_fingerprint, expires_at, used_at FROM challenges WHERE id = {challenge_id}")
            .select_one_as::<ChallengeRow>()
            .await?
            .ok_or(ApiErr::forbidden("invalid_challenge"))?;
    if row.cert_fingerprint != fingerprint || row.used_at.is_some() || row.expires_at <= now_ms() {
        return Err(ApiErr::forbidden("invalid_challenge"));
    }
    let key_fingerprint = guide_crypto::key_fingerprint(&input.sign_public_key, &input.wrap_public_key)
        .map_err(|_| ApiErr::bad_request("invalid_public_key"))?;
    let message = guide_crypto::enroll_challenge_bytes(&row.challenge, &fingerprint).map_err(|_| ApiErr::internal())?;
    guide_crypto::verify_signature(&input.sign_public_key, &message, &input.challenge_signature)
        .map_err(|_| ApiErr::forbidden("invalid_proof"))?;
    // Continuity: the approved key vouches for its successor (the F-01 comparison is not repeated).
    let current_version = db::query!("SELECT current_key_version FROM devices WHERE id = {device}")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let current_key = sign_public_key(&device, current_version)
        .await?
        .ok_or(ApiErr::forbidden("device_not_allowed"))?;
    guide_crypto::verify_signature(&current_key, &message, &input.current_key_signature)
        .map_err(|_| ApiErr::forbidden("invalid_proof"))?;
    let now = now_ms();
    let (previous, version) = tx(async |_| {
        let consumed = db::query!("UPDATE challenges SET used_at = {now} WHERE id = {challenge_id} AND used_at IS NULL AND expires_at > {now}")
            .update()
            .await?;
        if consumed != 1 {
            return fail(ApiErr::forbidden("invalid_challenge"));
        }
        let current = db::query!("SELECT current_key_version FROM devices WHERE id = {device} AND status = 'ACTIVE'")
            .scalar::<i64>()
            .await?
            .ok_or(ApiErr::forbidden("device_not_allowed"))?;
        if current != current_version {
            return fail(ApiErr::conflict("key_changed"));
        }
        let reused = db::query!("SELECT COUNT(*) FROM device_keys WHERE device_id = {device} AND fingerprint = {key_fingerprint}")
            .scalar::<i64>()
            .await?
            .unwrap_or(0);
        if reused > 0 {
            return fail(ApiErr::conflict("key_unchanged"));
        }
        let next = current + 1;
        db::query!(
            "INSERT INTO device_keys (device_id, version, sign_public_key, wrap_public_key, fingerprint, created_at, approved_at)
             VALUES ({device}, {next}, {input.sign_public_key}, {input.wrap_public_key}, {key_fingerprint}, {now}, {now})"
        )
        .insert()
        .await?;
        db::query!("UPDATE devices SET current_key_version = {next} WHERE id = {device} AND current_key_version = {current}").update().await?;
        audit::append(Event::new("device.key.rotate").actor(principal.actor()).device(device.as_str())).await?;
        Ok((current, next))
    })
    .await?;
    Ok(KeyRotationView {
        device_id: device.parse().map_err(|_| ApiErr::internal())?,
        key_version: version as u32,
        previous_key_version: previous as u32,
        key_fingerprint,
    })
}

// ---------------------------------------------------------------- devices

#[derive(db::FromRow)]
struct DeviceRow {
    id: String,
    user_id: String,
    username: String,
    name: String,
    status: String,
    cert_fingerprint: String,
    key_version: i64,
    key_fingerprint: String,
    created_at: i64,
    approved_at: Option<i64>,
    revoked_at: Option<i64>,
    cert_not_after: Option<i64>,
}

impl DeviceRow {
    fn view(self) -> DeviceView {
        DeviceView {
            id: self.id,
            user_id: self.user_id,
            username: self.username,
            name: self.name,
            status: self.status,
            cert_fingerprint: self.cert_fingerprint,
            key_version: self.key_version,
            key_fingerprint: self.key_fingerprint,
            created_at: self.created_at,
            approved_at: self.approved_at,
            revoked_at: self.revoked_at,
            cert_not_after: self.cert_not_after.map(|end| end * 1000),
        }
    }
}

pub async fn list_devices() -> ApiResult<Vec<DeviceView>> {
    Ok(list_devices_page(&PageQuery::default()).await?.0)
}

/// Keyset page by (created_at, id) (F-15); unpaged: every device, as before.
pub async fn list_devices_page(page: &PageQuery) -> ApiResult<(Vec<DeviceView>, Option<String>)> {
    let limit = if page.paged() { page.limit() } else { i64::MAX - 1 };
    let fetch = limit.saturating_add(1);
    let (after_at, after_id) = match page.time_key()? {
        Some((at, id)) => (Some(at), Some(id)),
        None => (None, None),
    };
    let mut rows = db::query!(
        "SELECT d.id, d.user_id, u.username, d.name, d.status, d.cert_fingerprint, k.version AS key_version,
                k.fingerprint AS key_fingerprint, d.created_at, d.approved_at, d.revoked_at,
                (SELECT c.not_after FROM device_certificates c WHERE c.fingerprint = d.cert_fingerprint) AS cert_not_after
         FROM devices d JOIN users u ON u.id = d.user_id
         JOIN device_keys k ON k.device_id = d.id AND k.version = d.current_key_version
         WHERE ({after_at} IS NULL OR d.created_at > {after_at} OR (d.created_at = {after_at} AND d.id > {after_id}))
         ORDER BY d.created_at, d.id LIMIT {fetch}"
    )
    .select_as::<DeviceRow>()
    .await?;
    let next = if rows.len() as i64 > limit {
        rows.truncate(limit as usize);
        rows.last().map(|d| format!("{}:{}", d.created_at, d.id))
    } else {
        None
    };
    Ok((rows.into_iter().map(DeviceRow::view).collect(), next))
}

/// `approve` follows the out-of-band key fingerprint comparison (F-01). For a CSR enrollment
/// (ADR 0005) the certificate is issued here, with the issuing CA, and bound to the device.
pub async fn update_device(actor: &str, id: &str, patch: DevicePatch) -> ApiResult<DeviceView> {
    let now = now_ms();
    match patch.action.as_str() {
        "approve" => {
            let csr = db::query!("SELECT csr_pem FROM csr_enrollments WHERE device_id = {id} AND state = 'PENDING'")
                .scalar::<String>()
                .await?;
            let ca = match &csr {
                Some(_) => Some(super::pki_issuing::require_signing()?),
                None => None,
            };
            tx(async |_| {
                let key = db::query!("SELECT k.fingerprint FROM devices d JOIN device_keys k ON k.device_id = d.id AND k.version = d.current_key_version WHERE d.id = {id}")
                    .scalar::<String>()
                    .await?;
                let Some(key) = key else { return fail(ApiErr::not_found()) };
                // Section 4.1.3: approval is the out-of-band fingerprint comparison, so it is mandatory.
                // Screens show it in groups, so white space from a copy does not count.
                let given: String = patch.key_fingerprint.as_deref().unwrap_or_default().split_whitespace().collect();
                if given.is_empty() {
                    return fail(ApiErr::bad_request("fingerprint_required").field("keyFingerprint", "required"));
                }
                if given != key {
                    audit::append(Event::new("admin.device.approve").result("denied").actor(actor).device(id).reason("fingerprint_mismatch")).await?;
                    return Ok(Err(ApiErr::conflict("fingerprint_mismatch")));
                }
                let changed = db::query!(
                    "UPDATE devices SET status = 'ACTIVE', approved_at = {now}, approved_by = {actor} WHERE id = {id} AND status = 'PENDING'"
                )
                .update()
                .await?;
                if changed != 1 {
                    return fail(ApiErr::conflict("invalid_state"));
                }
                db::query!("UPDATE device_keys SET approved_at = {now} WHERE device_id = {id} AND approved_at IS NULL").update().await?;
                if let (Some(csr), Some(ca)) = (&csr, &ca) {
                    let issued = super::pki_issuing::issue(ca, id, csr).await?;
                    db::query!("UPDATE devices SET cert_fingerprint = {issued.fingerprint} WHERE id = {id}").update().await?;
                    let changed = db::query!(
                        "UPDATE csr_enrollments SET state = 'APPROVED', certificate_pem = {issued.cert_pem}, chain_pem = {ca.chain_pem},
                         updated_at = {now} WHERE device_id = {id} AND state = 'PENDING'"
                    )
                    .update()
                    .await?;
                    if changed != 1 {
                        return fail(ApiErr::conflict("invalid_state"));
                    }
                    audit::append(Event::new("device.certificate.issue").actor(actor).device(id)).await?;
                }
                audit::append(Event::new("admin.device.approve").actor(actor).device(id)).await?;
                Ok(Ok(()))
            })
            .await??;
        }
        "revoke" => {
            tx(async |_| {
                let changed = db::query!("UPDATE devices SET status = 'REVOKED', revoked_at = {now} WHERE id = {id} AND status != 'REVOKED'")
                    .update()
                    .await?;
                if changed != 1 {
                    return fail(ApiErr::conflict("invalid_state"));
                }
                db::query!("UPDATE device_keys SET revoked_at = {now} WHERE device_id = {id} AND revoked_at IS NULL").update().await?;
                super::pki_issuing::revoke_device(id).await?;
                db::query!("UPDATE csr_enrollments SET state = 'REJECTED', updated_at = {now} WHERE device_id = {id} AND state = 'PENDING'")
                    .update()
                    .await?;
                db::query!("UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'DEVICE_REVOKED' WHERE device_id = {id} AND revoked_at IS NULL")
                    .update()
                    .await?;
                audit::append(Event::new("admin.device.revoke").actor(actor).device(id)).await?;
                crate::transfers::fail_open_for_device(id, "DEVICE_REVOKED").await?;
                Ok(())
            })
            .await?;
            super::pki_issuing::publish_crl().await;
            crate::signaling::hub().close_device(id, "DEVICE_REVOKED");
            crate::transfers::flush_notifications().await;
        }
        _ => return Err(ApiErr::bad_request("invalid_action")),
    }
    let device = db::query!(
        "SELECT d.id, d.user_id, u.username, d.name, d.status, d.cert_fingerprint, k.version AS key_version,
                k.fingerprint AS key_fingerprint, d.created_at, d.approved_at, d.revoked_at,
                (SELECT c.not_after FROM device_certificates c WHERE c.fingerprint = d.cert_fingerprint) AS cert_not_after
         FROM devices d JOIN users u ON u.id = d.user_id
         JOIN device_keys k ON k.device_id = d.id AND k.version = d.current_key_version
         WHERE d.id = {id}"
    )
    .select_one_as::<DeviceRow>()
    .await?;
    device.map(DeviceRow::view).ok_or(ApiErr::not_found())
}

// ---------------------------------------------------------------- directory

#[derive(db::FromRow)]
struct DirectoryRow {
    user_id: String,
    display_name: String,
    device_id: String,
    device_name: String,
    key_version: i64,
    sign_public_key: String,
    wrap_public_key: String,
    fingerprint: String,
}

impl DirectoryRow {
    fn entry(self) -> Option<DirectoryEntry> {
        Some(DirectoryEntry {
            user_id: self.user_id.parse().ok()?,
            display_name: self.display_name,
            device_id: self.device_id.parse().ok()?,
            device_name: self.device_name,
            key_version: self.key_version as u32,
            sign_public_key: self.sign_public_key,
            wrap_public_key: self.wrap_public_key,
            fingerprint: self.fingerprint,
        })
    }
}

/// Approved recipient devices of active USERs (minimum fields). Requires the USER role.
pub async fn directory(principal: &Principal) -> ApiResult<Vec<DirectoryEntry>> {
    principal.sender_device()?;
    let rows = db::query!(
        "SELECT u.id AS user_id, u.display_name, d.id AS device_id, d.name AS device_name, k.version AS key_version,
                k.sign_public_key, k.wrap_public_key, k.fingerprint
         FROM devices d JOIN users u ON u.id = d.user_id
         JOIN device_keys k ON k.device_id = d.id AND k.version = d.current_key_version
         WHERE d.status = 'ACTIVE' AND u.status = 'ACTIVE' AND u.roles LIKE '%\"USER\"%' AND k.revoked_at IS NULL
         ORDER BY u.display_name, d.name"
    )
    .select_as::<DirectoryRow>()
    .await?;
    let me = principal.device_id.clone();
    let scope = super::settings::current().await?.directory_scope;
    let group = match scope.as_str() {
        "same_group" => Some(same_group(&principal.user_id, None).await?),
        _ => None,
    };
    Ok(rows
        .into_iter()
        .filter(|r| Some(&r.device_id) != me.as_ref())
        .filter(|r| group.as_ref().is_none_or(|g| g.contains(&r.user_id)))
        .filter_map(DirectoryRow::entry)
        .collect())
}

/// F-14: whether `sender` may address `recipient` under the node's `directory_scope`.
/// `same_group`: both have the same non-empty group (set by the administrator, or the parent
/// entry of an LDAP user's DN); a user without a group reaches no one.
pub async fn may_reach(sender: &str, recipient: &str) -> ApiResult<bool> {
    let scope = super::settings::current().await?.directory_scope;
    if scope != "same_group" {
        return Ok(true);
    }
    Ok(!same_group(sender, Some(recipient)).await?.is_empty())
}

/// Users in the same non-empty group as `sender`: all of them, or only `recipient` if it is one.
async fn same_group(sender: &str, recipient: Option<&str>) -> ApiResult<HashSet<String>> {
    let ids = db::query!(
        "SELECT b.id FROM users a, users b WHERE a.id = {sender} AND ({recipient} IS NULL OR b.id = {recipient})
           AND COALESCE(NULLIF(a.directory_group, ''), CASE WHEN instr(a.ldap_dn, ',') > 0 THEN lower(substr(a.ldap_dn, instr(a.ldap_dn, ',') + 1)) END)
             = COALESCE(NULLIF(b.directory_group, ''), CASE WHEN instr(b.ldap_dn, ',') > 0 THEN lower(substr(b.ldap_dn, instr(b.ldap_dn, ',') + 1)) END)"
    )
    .select_as::<String>()
    .await?;
    Ok(ids.into_iter().collect())
}

/// Key lookups stay possible for peers the user already shares a transfer or a conversation
/// with (verifying an older envelope or receipt), even outside the current scope.
async fn related(me: &str, other: &str) -> ApiResult<bool> {
    let n = db::query!(
        "SELECT (SELECT COUNT(*) FROM transfers WHERE (sender_user_id = {me} AND recipient_user_id = {other})
                                                OR (sender_user_id = {other} AND recipient_user_id = {me}))
              + (SELECT COUNT(*) FROM conversation_members a JOIN conversation_members b ON a.conversation_id = b.conversation_id
                 WHERE a.user_id = {me} AND b.user_id = {other})"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(n > 0)
}

/// A device key version, for verifying envelopes and receipts of related transfers.
pub async fn device_key(principal: &Principal, device: &str, version: i64) -> ApiResult<DirectoryEntry> {
    principal.sender_device()?;
    let row = db::query!(
        "SELECT u.id AS user_id, u.display_name, d.id AS device_id, d.name AS device_name, k.version AS key_version,
                k.sign_public_key, k.wrap_public_key, k.fingerprint
         FROM devices d JOIN users u ON u.id = d.user_id JOIN device_keys k ON k.device_id = d.id
         WHERE d.id = {device} AND k.version = {version} AND k.approved_at IS NOT NULL"
    )
    .select_one_as::<DirectoryRow>()
    .await?
    .ok_or(ApiErr::not_found())?;
    if row.user_id != principal.user_id
        && !may_reach(&principal.user_id, &row.user_id).await?
        && !related(&principal.user_id, &row.user_id).await?
    {
        return Err(ApiErr::not_found());
    }
    row.entry().ok_or(ApiErr::not_found())
}

pub async fn sign_public_key(device: &str, version: i64) -> laravel::Result<Option<String>> {
    db::query!("SELECT sign_public_key FROM device_keys WHERE device_id = {device} AND version = {version}")
        .scalar::<String>()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_behind_one_address_wait_together_and_guesses_stay_limited() {
        let (office, other) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let mut budget = PollBudget::default();
        assert!((0..50 * 20).all(|_| budget.poll(office, 1)), "50 waiting devices");
        assert!((0..200).all(|_| budget.poll(office, 1)));
        assert!(!budget.poll(office, 1));
        assert!(budget.poll(office, 2));
        for _ in 0..MISSES_PER_MINUTE {
            assert!(budget.poll(other, 2));
            budget.miss(other, 2);
        }
        assert!(!budget.poll(other, 2) && budget.poll(office, 2));
        assert!(budget.poll(other, 3));
    }
}
