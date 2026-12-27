//! ADR 0005 Karar 2: LDAP / Active Directory sign-in.
//!
//! Order: bind with the service account → find the user (RFC 4515-escaped filter) → bind as the
//! found DN with the user's password → read group membership → roles. The user's password is
//! never stored or logged. Only `ldaps://` or StartTLS connections are made. A background sync
//! (at most every 15 minutes, inside `serve`) disables accounts that left the GUIDE group or
//! were disabled in the directory and closes their sessions and sockets.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use guide_contracts::Role;
pub use guide_contracts::{LdapStatus, LdapSyncReport, LdapTestResult};
use laravel::db;
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};

use super::audit::{self, Event};
use super::auth::{self, UserRow};
use super::support::{ApiErr, ApiResult, fail, iso, new_id, now_ms, tx};
use crate::config::guide::Guide;

pub const SYNC_INTERVAL: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_USER_FILTER: &str = "(&(objectClass=user)(sAMAccountName={username}))";
const TIMEOUT: Duration = Duration::from_secs(10);
/// Entries asked for per page (RFC 2696); below Active Directory's default `MaxPageSize` of 1000.
const PAGE_SIZE: i32 = 500;
/// AD `userAccountControl` ACCOUNTDISABLE.
const ACCOUNTDISABLE: u64 = 0x2;
/// `password_hash` of LDAP accounts: not a PHC string, so no local password can ever match.
pub const NO_LOCAL_PASSWORD: &str = "!ldap";

/// Stored connection settings (`ldap_settings` is never used for secrets: the service password
/// stays in a 0600 file named here). Environment variables take precedence.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LdapSettings {
    pub url: String,
    #[serde(default)]
    pub starttls: bool,
    /// PEM file with the directory's CA.
    pub ca_file: String,
    pub bind_dn: String,
    pub bind_password_file: String,
    pub user_base: String,
    #[serde(default)]
    pub user_filter: Option<String>,
    pub user_group_dn: String,
    #[serde(default)]
    pub admin_group_dn: Option<String>,
}

/// Effective, validated configuration.
#[derive(Debug, Clone)]
pub struct LdapConfig {
    pub settings: LdapSettings,
    pub host: String,
    username_attr: String,
}

fn env_settings() -> Option<LdapSettings> {
    let g = Guide::current();
    let url = g.ldap_url.clone().filter(|s| !s.is_empty())?;
    let text = |v: &Option<String>| v.clone().unwrap_or_default();
    Some(LdapSettings {
        url,
        starttls: g
            .ldap_starttls
            .as_deref()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes")),
        ca_file: text(&g.ldap_ca),
        bind_dn: text(&g.ldap_bind_dn),
        bind_password_file: text(&g.ldap_bind_password_file),
        user_base: text(&g.ldap_user_base),
        user_filter: g.ldap_user_filter.clone().filter(|s| !s.is_empty()),
        user_group_dn: text(&g.ldap_user_group_dn),
        admin_group_dn: g.ldap_admin_group_dn.clone().filter(|s| !s.is_empty()),
    })
}

/// Settings stored by an administrator (or tests); used when `GUIDE_LDAP_URL` is unset.
static STORED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<PathBuf, LdapSettings>>> =
    std::sync::LazyLock::new(Default::default);

fn stored_settings() -> Option<LdapSettings> {
    STORED.lock().unwrap().get(&super::support::data_dir()).cloned()
}

/// Validate settings: plain `ldap://` without StartTLS is refused (L06), every field is needed.
pub fn validate(settings: &LdapSettings) -> Result<LdapConfig, &'static str> {
    let url = settings.url.trim();
    let (scheme, rest) = url.split_once("://").ok_or("ldap_invalid_url")?;
    match scheme.to_ascii_lowercase().as_str() {
        "ldaps" if !settings.starttls => {}
        "ldaps" => return Err("ldap_invalid_url"),
        "ldap" if settings.starttls => {}
        "ldap" => return Err("ldap_plaintext_refused"),
        _ => return Err("ldap_invalid_url"),
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or("").to_string(),
        None => authority.split(':').next().unwrap_or("").to_string(),
    };
    if host.is_empty() {
        return Err("ldap_invalid_url");
    }
    for value in [
        &settings.ca_file,
        &settings.bind_dn,
        &settings.bind_password_file,
        &settings.user_base,
        &settings.user_group_dn,
    ] {
        if value.trim().is_empty() {
            return Err("ldap_incomplete");
        }
    }
    let filter = settings
        .user_filter
        .clone()
        .unwrap_or_else(|| DEFAULT_USER_FILTER.into());
    let username_attr = username_attribute(&filter).ok_or("ldap_invalid_filter")?;
    Ok(LdapConfig {
        settings: settings.clone(),
        host,
        username_attr,
    })
}

/// `(ATTR={username})` inside the filter template names the login attribute.
fn username_attribute(filter: &str) -> Option<String> {
    let at = filter.find("={username}")?;
    let start = filter[..at].rfind('(')? + 1;
    let attr = &filter[start..at];
    (!attr.is_empty() && attr.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).then(|| attr.to_string())
}

/// The effective configuration; `Ok(None)` when LDAP is not configured.
pub fn config() -> Result<Option<LdapConfig>, &'static str> {
    match env_settings().or_else(stored_settings) {
        Some(settings) => validate(&settings).map(Some),
        None => Ok(None),
    }
}

/// Store settings for this node (validated; plain LDAP refused). Not persisted across restarts:
/// production uses the GUIDE_LDAP_* environment.
pub async fn save_settings(actor: &str, settings: LdapSettings) -> ApiResult<LdapStatus> {
    validate(&settings).map_err(ApiErr::bad_request)?;
    STORED.lock().unwrap().insert(super::support::data_dir(), settings);
    tx(async |_| {
        audit::append(Event::new("admin.ldap.settings").actor(actor)).await?;
        Ok(())
    })
    .await?;
    Ok(status().await)
}

/// RFC 4515 assertion-value escaping: `\`, `*`, `(`, `)` and NUL become `\XX`; so do all other
/// control characters, for log-safety.
pub fn escape_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' | '*' | '(' | ')' => out.push_str(&format!("\\{:02x}", ch as u32)),
            c if c.is_ascii_control() => out.push_str(&format!("\\{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn user_filter(config: &LdapConfig, username: &str) -> String {
    let template = config
        .settings
        .user_filter
        .clone()
        .unwrap_or_else(|| DEFAULT_USER_FILTER.into());
    template.replace("{username}", &escape_filter_value(username))
}

fn normalize_dn(dn: &str) -> String {
    dn.split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(",")
}

// ---------------------------------------------------------------- connection

/// Per-operation limit. ldap3 consumes `with_timeout` with the next operation, so every bind and
/// search sets it again; an operation without one waits forever for a silent directory.
fn timeout() -> Duration {
    #[cfg(any(test, feature = "testing"))]
    if let Some(limit) = crate::testing::limits().ldap {
        return limit;
    }
    TIMEOUT
}

async fn connect(config: &LdapConfig) -> Result<Ldap, &'static str> {
    let ca = std::fs::read_to_string(&config.settings.ca_file).map_err(|_| "ldap_ca_unreadable")?;
    let tls = guide_pki::client_config_versions(&ca, None, &[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| "ldap_ca_invalid")?;
    let mut tls = (*tls).clone();
    tls.alpn_protocols.clear();
    let settings = LdapConnSettings::new()
        .set_config(Arc::new(tls))
        .set_starttls(config.settings.starttls)
        .set_conn_timeout(TIMEOUT);
    let (conn, ldap) = LdapConnAsync::with_settings(settings, config.settings.url.trim())
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "LDAP connection failed");
            "ldap_unreachable"
        })?;
    ldap3::drive!(conn);
    Ok(ldap)
}

async fn service_bind(config: &LdapConfig) -> Result<Ldap, &'static str> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&config.settings.bind_password_file)
            .map_err(|_| "ldap_bind_password_unreadable")?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err("ldap_bind_password_permissions");
        }
    }
    let password =
        std::fs::read_to_string(&config.settings.bind_password_file).map_err(|_| "ldap_bind_password_unreadable")?;
    let password = password.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        return Err("ldap_bind_password_unreadable");
    }
    let mut ldap = connect(config).await?;
    let result = ldap
        .with_timeout(timeout())
        .simple_bind(&config.settings.bind_dn, password)
        .await
        .map_err(|_| "ldap_unreachable")?;
    if result.rc != 0 {
        return Err("ldap_service_bind_failed");
    }
    Ok(ldap)
}

/// A directory account as GUIDE sees it.
#[derive(Debug, Clone)]
pub struct DirUser {
    pub dn: String,
    pub guid: String,
    pub username: String,
    pub display_name: String,
    pub disabled: bool,
    pub member: bool,
    pub admin: bool,
}

const ATTRS: &[&str] = &[
    "displayName",
    "cn",
    "objectGUID",
    "entryUUID",
    "userAccountControl",
    "memberOf",
    "sAMAccountName",
    "uid",
];

fn dir_user(config: &LdapConfig, entry: SearchEntry) -> Option<DirUser> {
    let first = |name: &str| {
        entry
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| v.first().cloned())
    };
    let guid = entry
        .bin_attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("objectGUID"))
        .and_then(|(_, v)| v.first())
        .map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
        .or_else(|| first("objectGUID"))
        .or_else(|| first("entryUUID"))?;
    let username = first(&config.username_attr)?;
    let groups: Vec<String> = entry
        .attrs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("memberOf"))
        .flat_map(|(_, v)| v.iter().map(|g| normalize_dn(g)))
        .collect();
    let user_group = normalize_dn(&config.settings.user_group_dn);
    let admin_group = config.settings.admin_group_dn.as_deref().map(normalize_dn);
    let uac = first("userAccountControl")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    Some(DirUser {
        display_name: first("displayName")
            .or_else(|| first("cn"))
            .unwrap_or_else(|| username.clone()),
        dn: entry.dn,
        guid,
        username,
        disabled: uac & ACCOUNTDISABLE != 0,
        member: groups.contains(&user_group),
        admin: admin_group.is_some_and(|g| groups.contains(&g)),
    })
}

/// Outcome of a directory credential check. Every failure looks the same to the caller's client.
pub enum Check {
    Valid(DirUser),
    /// Wrong password, unknown user, not in the GUIDE group, or disabled: audit reason code.
    Denied(&'static str),
    Unavailable(&'static str),
}

/// Verify `username`/`password` against the directory.
pub async fn check_credentials(config: &LdapConfig, username: &str, password: &str) -> Check {
    // An empty password would be an unauthenticated bind (RFC 4513 5.1.2) that "succeeds".
    if password.is_empty() || username.is_empty() || username.len() > 256 {
        return Check::Denied("invalid_credentials");
    }
    let mut ldap = match service_bind(config).await {
        Ok(ldap) => ldap,
        Err(code) => return Check::Unavailable(code),
    };
    let filter = user_filter(config, username);
    let found = match ldap
        .with_timeout(timeout())
        .search(&config.settings.user_base, Scope::Subtree, &filter, ATTRS.to_vec())
        .await
        .and_then(|r| r.success())
    {
        Ok((entries, _)) => entries,
        Err(_) => {
            let _ = ldap.unbind().await;
            return Check::Unavailable("ldap_search_failed");
        }
    };
    if found.len() != 1 {
        let _ = ldap.unbind().await;
        return Check::Denied("invalid_credentials");
    }
    let Some(user) = dir_user(config, SearchEntry::construct(found.into_iter().next().unwrap())) else {
        let _ = ldap.unbind().await;
        return Check::Denied("ldap_entry_incomplete");
    };
    let bound = ldap.with_timeout(timeout()).simple_bind(&user.dn, password).await;
    let _ = ldap.unbind().await;
    match bound {
        Ok(result) if result.rc == 0 => {}
        Ok(_) => return Check::Denied("invalid_credentials"),
        Err(_) => return Check::Unavailable("ldap_unreachable"),
    }
    if user.disabled {
        return Check::Denied("ldap_account_disabled");
    }
    if !user.member {
        return Check::Denied("ldap_not_in_group");
    }
    Check::Valid(user)
}

/// Refresh-time check (ADR 0005: a removed or disabled account is refused at the next refresh).
/// `None` when the directory cannot be asked: existing sessions keep running until they expire.
pub async fn still_allowed(username: &str, guid: Option<&str>) -> Option<bool> {
    let Ok(Some(config)) = config() else { return None };
    let mut ldap = service_bind(&config).await.ok()?;
    let filter = user_filter(&config, username);
    let found = ldap
        .with_timeout(timeout())
        .search(&config.settings.user_base, Scope::Subtree, &filter, ATTRS.to_vec())
        .await
        .and_then(|r| r.success());
    let _ = ldap.unbind().await;
    let (entries, _) = found.ok()?;
    let users: Vec<DirUser> = entries
        .into_iter()
        .filter_map(|e| dir_user(&config, SearchEntry::construct(e)))
        .collect();
    Some(
        users
            .iter()
            .any(|u| Some(u.guid.as_str()) == guid && u.member && !u.disabled),
    )
}

fn roles_for(user: &DirUser) -> Vec<Role> {
    if user.admin {
        vec![Role::Admin, Role::User]
    } else {
        vec![Role::User]
    }
}

fn valid_username(name: &str) -> bool {
    (3..=64).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Create or update the local record of a directory account (inside a transaction). A local
/// account with the same username is never taken over. Returns the user id.
pub async fn upsert(user: &DirUser) -> laravel::Result<Option<String>> {
    let roles = serde_json::to_string(&roles_for(user)).unwrap();
    let now = now_ms();
    let existing = db::query!("SELECT id FROM users WHERE ldap_guid = {user.guid}")
        .scalar::<String>()
        .await?;
    if let Some(id) = existing {
        let old_roles = db::query!("SELECT roles FROM users WHERE id = {id}")
            .scalar::<String>()
            .await?
            .unwrap_or_default();
        db::query!(
            "UPDATE users SET ldap_dn = {user.dn}, display_name = {user.display_name}, roles = {roles}, updated_at = {now}
             WHERE id = {id} AND (ldap_dn IS NOT {user.dn} OR display_name IS NOT {user.display_name} OR roles IS NOT {roles})"
        )
        .update()
        .await?;
        if old_roles != roles {
            db::query!("UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'USER_CHANGED' WHERE user_id = {id} AND revoked_at IS NULL")
                .update()
                .await?;
        }
        return Ok(Some(id));
    }
    // An account converted by an administrator (`convert_to_ldap`) is linked on first contact.
    let converted = db::query!(
        "SELECT id FROM users WHERE username = {user.username} AND auth_source = 'ldap' AND ldap_guid IS NULL"
    )
    .scalar::<String>()
    .await?;
    if let Some(id) = converted {
        db::query!(
            "UPDATE users SET ldap_guid = {user.guid}, ldap_dn = {user.dn}, display_name = {user.display_name}, roles = {roles}, updated_at = {now}
             WHERE id = {id}"
        )
        .update()
        .await?;
        return Ok(Some(id));
    }
    if !valid_username(&user.username) {
        return Ok(None);
    }
    let taken = db::query!("SELECT COUNT(*) FROM users WHERE username = {user.username}")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    if taken > 0 {
        return Ok(None);
    }
    let id = new_id();
    db::query!(
        "INSERT INTO users (id, username, display_name, password_hash, roles, status, auth_source, ldap_dn, ldap_guid, created_at, updated_at)
         VALUES ({id}, {user.username}, {user.display_name}, {NO_LOCAL_PASSWORD}, {roles}, 'ACTIVE', 'ldap', {user.dn}, {user.guid}, {now}, {now})"
    )
    .insert()
    .await?;
    audit::append(Event::new("ldap.user.provision").actor(id.as_str())).await?;
    Ok(Some(id))
}

/// Convert a local account into a directory account (its local password is removed). The last
/// active local administrator can never be converted (ADR 0005: local recovery is kept).
pub async fn convert_to_ldap(actor: &str, user_id: &str) -> ApiResult<()> {
    tx(async |_| {
        let Some(user) = auth::find_user(user_id).await? else { return fail(ApiErr::not_found()) };
        if user.auth_source == "ldap" {
            return fail(ApiErr::conflict("already_ldap"));
        }
        if user.roles().contains(&Role::Admin) && user.status == "ACTIVE" && local_admins().await? <= 1 {
            return fail(ApiErr::conflict("last_local_admin"));
        }
        let now = now_ms();
        db::query!(
            "UPDATE users SET auth_source = 'ldap', password_hash = {NO_LOCAL_PASSWORD}, updated_at = {now} WHERE id = {user_id}"
        )
        .update()
        .await?;
        db::query!("UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'USER_CHANGED' WHERE user_id = {user_id} AND revoked_at IS NULL")
            .update()
            .await?;
        audit::append(Event::new("admin.user.ldap_convert").actor(actor).reason(Some(user_id))).await?;
        Ok(())
    })
    .await?;
    crate::signaling::hub().close_user(user_id, "USER_CHANGED");
    Ok(())
}

pub async fn local_admins() -> laravel::Result<i64> {
    Ok(db::query!(
        "SELECT COUNT(*) FROM users WHERE status = 'ACTIVE' AND auth_source = 'local' AND roles LIKE '%\"ADMIN\"%'"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0))
}

/// First sign-in of a directory account: the username is not a local account and LDAP is on.
/// Called by `auth::authenticate`; `existing` is the local row for the username, if any.
pub async fn sign_in(
    existing: Option<&UserRow>,
    username: &str,
    password: &str,
) -> Result<UserRow, (&'static str, bool)> {
    let config = match config() {
        Ok(Some(config)) => config,
        _ => return Err(("invalid_credentials", true)),
    };
    match check_credentials(&config, username, password).await {
        Check::Valid(user) => {
            if let Some(row) = existing
                && row.ldap_guid.as_deref().is_some_and(|g| g != user.guid)
            {
                return Err(("ldap_identity_changed", true));
            }
            let id = tx(async |_| {
                let id = upsert(&user).await?;
                if let Some(id) = &id {
                    audit::append(Event::new("auth.ldap.login").actor(id.as_str())).await?;
                }
                Ok(id)
            })
            .await
            .map_err(|_| ("ldap_unavailable", false))?;
            let Some(id) = id else {
                return Err(("ldap_username_conflict", true));
            };
            auth::find_user(&id)
                .await
                .ok()
                .flatten()
                .ok_or(("ldap_unavailable", false))
        }
        Check::Denied(reason) => Err((reason, true)),
        // An unreachable directory is not the user's fault: not counted towards lockout.
        Check::Unavailable(reason) => Err((reason, false)),
    }
}

// ---------------------------------------------------------------- sync

async fn record_state(error: Option<&str>) {
    let now = now_ms();
    let _ = match error {
        None => {
            db::query!("UPDATE ldap_state SET last_sync_at = {now}, last_error_code = NULL WHERE id = 1")
                .update()
                .await
        }
        Some(code) => {
            db::query!("UPDATE ldap_state SET last_error_code = {code} WHERE id = 1")
                .update()
                .await
        }
    };
}

#[derive(db::FromRow)]
struct LdapUserRow {
    id: String,
    ldap_guid: Option<String>,
    status: String,
    roles: String,
}

/// Every entry matching `filter`, page by page. Complete or an error: a page that fails, times
/// out or hits a size limit discards the pages before it.
async fn search_all(ldap: &mut Ldap, config: &LdapConfig, filter: &str) -> ldap3::result::Result<Vec<SearchEntry>> {
    let adapters: Vec<Box<dyn Adapter<_, _>>> =
        vec![Box::new(EntriesOnly::new()), Box::new(PagedResults::new(PAGE_SIZE))];
    let mut stream = ldap
        .with_timeout(timeout())
        .streaming_search_with(
            adapters,
            &config.settings.user_base,
            Scope::Subtree,
            filter,
            ATTRS.to_vec(),
        )
        .await?;
    let mut entries = Vec::new();
    while let Some(entry) = stream.next().await? {
        entries.push(SearchEntry::construct(entry));
    }
    stream.finish().await.success()?;
    Ok(entries)
}

/// One synchronisation pass: provision GUIDE-group members, disable local records of accounts
/// that left the group, were disabled or vanished, and close their sessions and sockets. An
/// unreachable directory, an incomplete or an empty member list changes nothing.
pub async fn sync() -> ApiResult<LdapSyncReport> {
    let config = match config() {
        Ok(Some(config)) => config,
        Ok(None) => return Err(ApiErr::bad_request("ldap_disabled")),
        Err(code) => return Err(ApiErr::bad_request(code)),
    };
    let mut ldap = match service_bind(&config).await {
        Ok(ldap) => ldap,
        Err(code) => {
            record_state(Some(code)).await;
            return Err(ApiErr::unavailable("ldap_unavailable"));
        }
    };
    let filter = format!("(memberOf={})", escape_filter_value(&config.settings.user_group_dn));
    let result = search_all(&mut ldap, &config, &filter).await;
    let _ = ldap.unbind().await;
    let entries = match result {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(error = %error, "LDAP member list incomplete; nothing changed");
            record_state(Some("ldap_search_failed")).await;
            return Err(ApiErr::unavailable("ldap_unavailable"));
        }
    };
    let members: Vec<DirUser> = entries
        .into_iter()
        .filter_map(|e| dir_user(&config, e))
        .filter(|u| u.member)
        .collect();
    let rows = db::query!("SELECT id, ldap_guid, status, roles FROM users WHERE auth_source = 'ldap'")
        .select_as::<LdapUserRow>()
        .await?;
    if members.is_empty() && !rows.is_empty() {
        record_state(Some("ldap_sync_empty")).await;
        return Err(ApiErr::unavailable("ldap_sync_empty"));
    }
    let mut report = LdapSyncReport {
        at: iso(now_ms()),
        checked: members.len() as u32,
        provisioned: 0,
        disabled: 0,
        role_changes: 0,
    };
    let mut closed = Vec::new();
    for member in members.iter().filter(|m| !m.disabled) {
        let known = rows
            .iter()
            .find(|r| r.ldap_guid.as_deref() == Some(member.guid.as_str()));
        let before = known.map(|r| r.roles.clone());
        let id = tx(async |_| upsert(member).await).await?;
        match (known, id) {
            (None, Some(_)) => report.provisioned += 1,
            (Some(row), Some(id)) => {
                let after = auth::find_user(&id).await?.map(|u| u.roles).unwrap_or_default();
                if before.as_deref() != Some(after.as_str()) && row.status == "ACTIVE" {
                    report.role_changes += 1;
                    closed.push((id, "USER_CHANGED"));
                }
            }
            _ => {}
        }
    }
    // Re-read: the pass above links converted accounts to their directory identity.
    let rows = db::query!("SELECT id, ldap_guid, status, roles FROM users WHERE auth_source = 'ldap'")
        .select_as::<LdapUserRow>()
        .await?;
    for row in rows.iter().filter(|r| r.status == "ACTIVE") {
        let still = members
            .iter()
            .any(|m| !m.disabled && Some(m.guid.as_str()) == row.ldap_guid.as_deref());
        if still {
            continue;
        }
        let now = now_ms();
        tx(async |_| {
            db::query!("UPDATE users SET status = 'DISABLED', updated_at = {now} WHERE id = {row.id} AND status = 'ACTIVE'").update().await?;
            db::query!("UPDATE auth_sessions SET revoked_at = {now}, revoke_reason = 'LDAP_DISABLED' WHERE user_id = {row.id} AND revoked_at IS NULL")
                .update()
                .await?;
            let devices = db::query!("SELECT id FROM devices WHERE user_id = {row.id}").select_as::<String>().await?;
            for device in devices {
                crate::transfers::fail_open_for_device(&device, "USER_LOCKED").await?;
            }
            audit::append(Event::new("ldap.sync.disabled").actor(row.id.as_str())).await?;
            Ok(())
        })
        .await?;
        report.disabled += 1;
        closed.push((row.id.clone(), "LDAP_DISABLED"));
    }
    for (user, reason) in closed {
        crate::signaling::hub().close_user(&user, reason);
    }
    crate::transfers::flush_notifications().await;
    record_state(None).await;
    Ok(report)
}

/// Background loop for `serve`: sync every [`SYNC_INTERVAL`] while LDAP is configured.
pub async fn sync_worker() {
    loop {
        tokio::time::sleep(SYNC_INTERVAL).await;
        if matches!(config(), Ok(Some(_)))
            && let Err(error) = sync().await
        {
            tracing::warn!(code = error.code, "LDAP sync failed");
        }
    }
}

// ---------------------------------------------------------------- panel / admin API

#[derive(db::FromRow)]
struct StateRow {
    last_sync_at: Option<i64>,
    last_error_code: Option<String>,
}

/// `GET /admin/ldap` and the panel's LDAP card.
pub async fn status() -> LdapStatus {
    let state = db::query!("SELECT last_sync_at, last_error_code FROM ldap_state WHERE id = 1")
        .select_one_as::<StateRow>()
        .await
        .ok()
        .flatten();
    let users = db::query!("SELECT COUNT(*) FROM users WHERE auth_source = 'ldap'")
        .scalar::<i64>()
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    let (enabled, host, mode, config_error) = match config() {
        Ok(Some(c)) => (
            true,
            Some(c.host.clone()),
            Some(if c.settings.starttls { "starttls" } else { "ldaps" }.to_string()),
            None,
        ),
        Ok(None) => (false, None, None, None),
        Err(code) => (false, None, None, Some(code.to_string())),
    };
    LdapStatus {
        enabled,
        url_host: host,
        mode,
        last_sync_at: state.as_ref().and_then(|s| s.last_sync_at).map(iso),
        last_error_code: config_error.or_else(|| state.and_then(|s| s.last_error_code)),
        ldap_users: users,
    }
}

/// "Bağlantıyı sına": a service-account bind.
pub async fn test_connection() -> ApiResult<LdapTestResult> {
    let config = match config() {
        Ok(Some(config)) => config,
        Ok(None) => return Err(ApiErr::bad_request("ldap_disabled")),
        Err(code) => return Err(ApiErr::bad_request(code)),
    };
    let started = Instant::now();
    let outcome = service_bind(&config).await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(match outcome {
        Ok(mut ldap) => {
            let _ = ldap.unbind().await;
            LdapTestResult {
                ok: true,
                error_code: None,
                elapsed_ms,
                group_found: None,
                member_count: None,
            }
        }
        Err(code) => LdapTestResult {
            ok: false,
            error_code: Some(code.into()),
            elapsed_ms,
            group_found: None,
            member_count: None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_rfc4515_specials() {
        assert_eq!(escape_filter_value("a*)(uid=*"), "a\\2a\\29\\28uid=\\2a");
        assert_eq!(escape_filter_value("x\\y\0"), "x\\5cy\\00");
        assert_eq!(escape_filter_value("Çağrı*"), "Çağrı\\2a");
        assert_eq!(
            username_attribute(DEFAULT_USER_FILTER).as_deref(),
            Some("sAMAccountName")
        );
        assert_eq!(username_attribute("(uid={username})").as_deref(), Some("uid"));
    }
}
