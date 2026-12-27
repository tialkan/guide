//! ADR 0005 Karar 2: LDAP / Active Directory sign-in.
//!
//! Order: bind with the service account → find the user (RFC 4515-escaped filter) → count the
//! attempt against that directory account → bind as the found DN with the user's password → read
//! group membership → roles. The user's password is
//! never stored or logged. Only `ldaps://` or StartTLS connections are made. A background sync
//! (at most every 15 minutes, inside `serve`) disables accounts that left the GUIDE group or
//! were disabled in the directory and closes their sessions and sockets; an account it closed
//! opens again when the person returns.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use guide_contracts::Role;
pub use guide_contracts::{LdapStatus, LdapSyncReport, LdapTestResult};
use laravel::db;
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use serde::{Deserialize, Serialize};

use super::audit::{self, Event};
use super::auth::{self, AccountLimit, Refusal, UserRow};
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
static STORED: LazyLock<Mutex<std::collections::HashMap<PathBuf, LdapSettings>>> = LazyLock::new(Default::default);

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

fn filter_for(config: &LdapConfig, value: &str) -> String {
    let template = config.settings.user_filter.as_deref().unwrap_or(DEFAULT_USER_FILTER);
    template.replace("{username}", value)
}

fn user_filter(config: &LdapConfig, username: &str) -> String {
    filter_for(config, &escape_filter_value(username))
}

/// `filter`, limited to people the configured user filter admits under any name: the filter may be
/// the only place that says an account is closed, so no search may go around it.
fn admitted(config: &LdapConfig, filter: &str) -> String {
    format!("(&{filter}{})", filter_for(config, "*"))
}

fn member_filter(config: &LdapConfig) -> String {
    let group = escape_filter_value(&config.settings.user_group_dn);
    admitted(config, &format!("(memberOf={group})"))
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

/// Refused by the directory, or judged by nobody because it could not be asked.
fn denied(reason: &'static str) -> Refusal {
    Refusal { reason, counted: true }
}

fn unavailable(reason: &'static str) -> Refusal {
    Refusal { reason, counted: false }
}

/// The directory account a typed name leads to, with the connection that found it.
async fn find_account(config: &LdapConfig, username: &str) -> Result<(Ldap, DirUser), Refusal> {
    let mut ldap = service_bind(config).await.map_err(unavailable)?;
    let found = search_users(&mut ldap, config, &user_filter(config, username)).await;
    let user = match found {
        Ok(entries) if entries.len() == 1 => {
            dir_user(config, entries.into_iter().next().unwrap()).ok_or(denied("ldap_entry_incomplete"))
        }
        Ok(_) => Err(denied("invalid_credentials")),
        Err(_) => Err(unavailable("ldap_search_failed")),
    };
    match user {
        Ok(user) => Ok((ldap, user)),
        Err(refusal) => {
            let _ = ldap.unbind().await;
            Err(refusal)
        }
    }
}

async fn search_users(ldap: &mut Ldap, config: &LdapConfig, filter: &str) -> ldap3::result::Result<Vec<SearchEntry>> {
    let (entries, _) = ldap
        .with_timeout(timeout())
        .search(&config.settings.user_base, Scope::Subtree, filter, ATTRS.to_vec())
        .await?
        .success()?;
    Ok(entries.into_iter().map(SearchEntry::construct).collect())
}

/// Bind as the account found with the password given, then check that it may use GUIDE.
async fn check_password(mut ldap: Ldap, user: &DirUser, password: &str) -> Result<(), Refusal> {
    let bound = ldap.with_timeout(timeout()).simple_bind(&user.dn, password).await;
    let _ = ldap.unbind().await;
    match bound {
        Ok(result) if result.rc == 0 => {}
        Ok(_) => return Err(denied("invalid_credentials")),
        Err(_) => return Err(unavailable("ldap_unreachable")),
    }
    if user.disabled {
        return Err(denied("ldap_account_disabled"));
    }
    if !user.member {
        return Err(denied("ldap_not_in_group"));
    }
    Ok(())
}

/// Filter for a stored directory identity: `objectGUID` is binary and stored as 32 hex digits,
/// `entryUUID` is text. `None`: another form, which only a search by name can find.
fn guid_filter(guid: &str) -> Option<String> {
    if guid.len() == 32 && guid.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes: String = guid
            .as_bytes()
            .chunks(2)
            .map(|pair| format!("\\{}{}", pair[0] as char, pair[1] as char))
            .collect();
        return Some(format!("(objectGUID={bytes})"));
    }
    (guid.len() == 36 && guid.parse::<uuid::Uuid>().is_ok()).then(|| format!("(entryUUID={guid})"))
}

/// Refresh-time check (ADR 0005: a removed or disabled account is refused at the next refresh).
/// Asks for the directory identity, so somebody whose login name changed is still found.
/// `None` when the directory cannot be asked or its answer is ambiguous: existing sessions keep
/// running until they expire.
pub async fn still_allowed(username: &str, guid: Option<&str>) -> Option<bool> {
    let Ok(Some(config)) = config() else { return None };
    let filters = guid
        .and_then(guid_filter)
        .map(|filter| admitted(&config, &filter))
        .into_iter()
        .chain([user_filter(&config, username)]);
    let mut ldap = service_bind(&config).await.ok()?;
    let mut allowed = None;
    let mut unreadable = false;
    for filter in filters {
        // A directory that rejects the identity filter still answers the search by name.
        let Ok(entries) = search_users(&mut ldap, &config, &filter).await else {
            allowed = None;
            continue;
        };
        allowed = Some(false);
        let found = entries.len();
        let users: Vec<DirUser> = entries.into_iter().filter_map(|e| dir_user(&config, e)).collect();
        unreadable |= users.len() < found;
        let users: Vec<DirUser> = users.into_iter().filter(|u| Some(u.guid.as_str()) == guid).collect();
        match users.as_slice() {
            [] => {}
            [user] => {
                allowed = Some(user.member && !user.disabled);
                break;
            }
            _ => {
                allowed = None;
                break;
            }
        }
    }
    let _ = ldap.unbind().await;
    // An entry that does not show whose it is may be this very account.
    allowed.filter(|allowed| *allowed || !unreadable)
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

#[derive(db::FromRow)]
struct KnownRow {
    id: String,
    username: String,
    roles: String,
}

/// The local name after the directory renamed the account; the old one if the new one cannot be used.
async fn renamed(known: &KnownRow, user: &DirUser) -> laravel::Result<String> {
    if known.username == user.username {
        return Ok(known.username.clone());
    }
    let taken = db::query!("SELECT COUNT(*) FROM users WHERE username = {user.username} AND id != {known.id}")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let problem = match (valid_username(&user.username), taken) {
        (true, 0) => None,
        (true, _) => Some("ldap_username_conflict"),
        (false, _) => Some("ldap_username_invalid"),
    };
    let event = Event::new("ldap.user.rename").actor(known.id.as_str());
    match problem {
        None => {
            audit::append(event).await?;
            Ok(user.username.clone())
        }
        Some(reason) => {
            // Every sync meets the same conflict again: one event for each new name.
            static REPORTED: LazyLock<Mutex<HashSet<(PathBuf, String, String)>>> = LazyLock::new(Default::default);
            let key = (super::support::data_dir(), known.id.clone(), user.username.clone());
            if REPORTED.lock().unwrap().insert(key) {
                audit::append(event.result("denied").reason(reason)).await?;
            }
            Ok(known.username.clone())
        }
    }
}

/// Open an account the directory had closed; one closed by an administrator stays closed.
async fn reopen(id: &str) -> laravel::Result<()> {
    let now = now_ms();
    let opened = db::query!(
        "UPDATE users SET status = 'ACTIVE', disabled_by = NULL, updated_at = {now}
         WHERE id = {id} AND status = 'DISABLED' AND disabled_by = 'ldap'"
    )
    .update()
    .await?;
    if opened > 0 {
        audit::append(Event::new("ldap.user.reopen").actor(id)).await?;
    }
    Ok(())
}

/// Create or update the local record of a directory account that may use GUIDE (inside a
/// transaction). An account the directory had closed opens again; one closed by an administrator
/// stays closed. A local account with the same username is never taken over. Returns the user id.
pub async fn upsert(user: &DirUser) -> laravel::Result<Option<String>> {
    let roles = serde_json::to_string(&roles_for(user)).unwrap();
    let now = now_ms();
    let existing = db::query!("SELECT id, username, roles FROM users WHERE ldap_guid = {user.guid}")
        .select_one_as::<KnownRow>()
        .await?;
    if let Some(known) = existing {
        let id = known.id.clone();
        let username = renamed(&known, user).await?;
        db::query!(
            "UPDATE users SET username = {username}, ldap_dn = {user.dn}, display_name = {user.display_name}, roles = {roles}, updated_at = {now}
             WHERE id = {id} AND (username IS NOT {username} OR ldap_dn IS NOT {user.dn} OR display_name IS NOT {user.display_name} OR roles IS NOT {roles})"
        )
        .update()
        .await?;
        reopen(&id).await?;
        if known.roles != roles {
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
        reopen(&id).await?;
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

/// Sign-in of a directory account: the username is not a local account and LDAP is on.
/// Called by `auth::authenticate`; `existing` is the local row for the username, if any, and
/// `owner` the only account this password may be tried on (enrollment).
pub(super) async fn sign_in(
    existing: Option<&UserRow>,
    owner: Option<&UserRow>,
    username: &str,
    password: &str,
    limit: &AccountLimit<'_>,
) -> Result<UserRow, Refusal> {
    let Ok(Some(config)) = config() else {
        return Err(denied("invalid_credentials"));
    };
    // An empty password would be an unauthenticated bind (RFC 4513 5.1.2) that "succeeds".
    if password.is_empty() || username.is_empty() || username.len() > 256 {
        return Err(denied("invalid_credentials"));
    }
    let (mut ldap, user) = find_account(&config, username).await?;
    let is_owner = owner.is_none_or(|o| match &o.ldap_guid {
        Some(guid) => *guid == user.guid,
        // Converted by an administrator, not linked yet.
        None => o.username == user.username,
    });
    let allowed = if is_owner {
        limit.reserve(&user.guid).await
    } else {
        let _ = ldap.unbind().await;
        return Err(denied("ldap_identity_mismatch"));
    };
    if !matches!(allowed, Ok(true)) {
        let _ = ldap.unbind().await;
        return Err(match allowed {
            Ok(_) => denied(auth::LOCKED),
            Err(_) => unavailable("ldap_unavailable"),
        });
    }
    if let Err(refusal) = check_password(ldap, &user, password).await {
        if !refusal.counted {
            let _ = limit.release(&user.guid).await;
        }
        return Err(refusal);
    }
    let _ = limit.forget(&user.guid).await;
    if let Some(row) = existing
        && row.ldap_guid.as_deref().is_some_and(|g| g != user.guid)
    {
        return Err(denied("ldap_identity_changed"));
    }
    let id = tx(async |_| {
        let id = upsert(&user).await?;
        if let Some(id) = &id {
            audit::append(Event::new("auth.ldap.login").actor(id.as_str())).await?;
        }
        Ok(id)
    })
    .await
    .map_err(|_| unavailable("ldap_unavailable"))?;
    let Some(id) = id else {
        return Err(denied("ldap_username_conflict"));
    };
    auth::find_user(&id)
        .await
        .ok()
        .flatten()
        .ok_or(unavailable("ldap_unavailable"))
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

/// Nodes (by data directory) with a sync running.
static RUNNING: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);

struct Running(PathBuf);

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.lock().unwrap().remove(&self.0);
    }
}

/// Run one synchronisation pass and wait for its report. The pass is a task of its own, so a
/// caller that goes away (closed page, request time limit) does not cut it short, and only one
/// runs at a time: 409 while another is under way.
pub async fn sync() -> ApiResult<LdapSyncReport> {
    let node = super::support::data_dir();
    if !RUNNING.lock().unwrap().insert(node.clone()) {
        return Err(ApiErr::conflict("ldap_sync_running"));
    }
    let running = Running(node);
    laravel::task::spawn(async move {
        let _running = running;
        sync_pass().await
    })
    .await
    .map_err(|_| ApiErr::internal())?
}

/// Closing at least this many accounts, and a fifth of the active ones, looks like a mistake in
/// the directory rather than people leaving.
const MASS_DISABLE: usize = 5;

/// One synchronisation pass: provision GUIDE-group members, disable local records of accounts
/// that left the group, were disabled or vanished, and close their sessions and sockets. An
/// unreachable directory, an incomplete or an empty member list changes nothing. A member whose
/// entry cannot be read may be anybody: then only accounts the directory shows as disabled close.
async fn sync_pass() -> ApiResult<LdapSyncReport> {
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
    let result = search_all(&mut ldap, &config, &member_filter(&config)).await;
    let _ = ldap.unbind().await;
    let entries = match result {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(error = %error, "LDAP member list incomplete; nothing changed");
            record_state(Some("ldap_search_failed")).await;
            return Err(ApiErr::unavailable("ldap_unavailable"));
        }
    };
    let listed = entries.len();
    // The search returned members only: one that does not show its group hides it, too.
    let members: Vec<DirUser> = entries
        .into_iter()
        .filter_map(|e| dir_user(&config, e))
        .filter(|u| u.member)
        .collect();
    let unreadable = listed - members.len();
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
        unreadable: unreadable as u32,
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
    let active: Vec<_> = rows.iter().filter(|r| r.status == "ACTIVE").collect();
    for row in &active {
        let seen = members
            .iter()
            .find(|m| Some(m.guid.as_str()) == row.ldap_guid.as_deref());
        if seen.map_or(unreadable > 0, |m| !m.disabled) {
            continue;
        }
        let now = now_ms();
        tx(async |_| {
            db::query!("UPDATE users SET status = 'DISABLED', disabled_by = 'ldap', updated_at = {now} WHERE id = {row.id} AND status = 'ACTIVE'").update().await?;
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
    if unreadable > 0 {
        tracing::warn!(
            unreadable,
            "Dizin eşitlemesi: bazı üyelerin bilgisi okunamadı. Listede görünmeyen hesaplar kapatılmadı. Servis hesabının okuma iznini denetleyin."
        );
        db::query!("UPDATE ldap_state SET last_error_code = 'ldap_sync_incomplete' WHERE id = 1")
            .update()
            .await?;
    }
    let disabled = report.disabled as usize;
    if disabled >= MASS_DISABLE && disabled * 5 >= active.len() {
        tracing::error!(
            disabled,
            active = active.len(),
            "Dizin eşitlemesi çok sayıda hesabı kapattı. Dizindeki GUIDE grubunu denetleyin. Kişiler gruba dönünce hesapları yeniden açılır."
        );
        // Shown on the panel's LDAP card until the next pass.
        db::query!("UPDATE ldap_state SET last_error_code = 'ldap_mass_disable' WHERE id = 1")
            .update()
            .await?;
        let reason = format!("disabled:{disabled}/{}", active.len());
        tx(async |_| {
            audit::append(Event::new("ldap.sync.mass_disable").reason(reason.as_str())).await?;
            Ok(())
        })
        .await?;
    }
    Ok(report)
}

/// Background loop for `serve`: sync every [`SYNC_INTERVAL`] while LDAP is configured.
pub async fn sync_worker() {
    loop {
        tokio::time::sleep(SYNC_INTERVAL).await;
        if matches!(config(), Ok(Some(_)))
            && let Err(error) = sync().await
            && error.code != "ldap_sync_running"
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

/// "Bağlantıyı sına": a service-account bind, then what a sync would see of the GUIDE group.
/// `ok` with the code `ldap_group_empty`: the connection works but nobody could sign in.
pub async fn test_connection() -> ApiResult<LdapTestResult> {
    let config = match config() {
        Ok(Some(config)) => config,
        Ok(None) => return Err(ApiErr::bad_request("ldap_disabled")),
        Err(code) => return Err(ApiErr::bad_request(code)),
    };
    let started = Instant::now();
    let mut result = LdapTestResult {
        ok: true,
        error_code: None,
        elapsed_ms: 0,
        group_found: None,
        member_count: None,
    };
    match service_bind(&config).await {
        Ok(mut ldap) => {
            match search_group(&mut ldap, &config).await {
                Ok((found, members)) => {
                    result.group_found = Some(found);
                    result.member_count = Some(members);
                    result.error_code = (members == 0).then(|| "ldap_group_empty".into());
                }
                Err(_) => {
                    result.ok = false;
                    result.error_code = Some("ldap_search_failed".into());
                }
            }
            let _ = ldap.unbind().await;
        }
        Err(code) => {
            result.ok = false;
            result.error_code = Some(code.into());
        }
    }
    result.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(result)
}

/// Whether the GUIDE group exists and how many people it has under the user base. A group entry
/// the service account may not read still shows through its members.
async fn search_group(ldap: &mut Ldap, config: &LdapConfig) -> ldap3::result::Result<(bool, u32)> {
    let members = search_all(ldap, config, &member_filter(config)).await?;
    let count = members
        .into_iter()
        .filter_map(|e| dir_user(config, e))
        .filter(|u| u.member && !u.disabled)
        .count() as u32;
    let group = ldap
        .with_timeout(timeout())
        .search(
            &config.settings.user_group_dn,
            Scope::Base,
            "(objectClass=*)",
            vec!["cn"],
        )
        .await?;
    Ok((count > 0 || (group.1.rc == 0 && !group.0.is_empty()), count))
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

    #[test]
    fn a_stored_identity_is_searched_in_its_own_form() {
        assert_eq!(
            guid_filter("0a1b2c3d4e5f60718293a4b5c6d7e8f9").as_deref(),
            Some("(objectGUID=\\0a\\1b\\2c\\3d\\4e\\5f\\60\\71\\82\\93\\a4\\b5\\c6\\d7\\e8\\f9)")
        );
        assert_eq!(
            guid_filter("85191ad6-8ca7-4616-ba27-e0130cd7a959").as_deref(),
            Some("(entryUUID=85191ad6-8ca7-4616-ba27-e0130cd7a959)")
        );
        for other in ["", "alice", "*)(uid=*", "0123456789abcdef"] {
            assert_eq!(guid_filter(other), None, "{other}");
        }
        // The library turns the escaped form back into the 16 bytes.
        assert!(ldap3::parse_filter(guid_filter("0a1b2c3d4e5f60718293a4b5c6d7e8f9").unwrap()).is_ok());
    }
}
