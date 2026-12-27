use std::collections::HashMap;

use guide_contracts::Role;
use laravel::db;
use laravel::http::{IntoResponse, Request, Response};
use laravel::prelude::*;
use serde_json::{Value, json};

use super::{actor, back_err, back_msg, back_ok};
use crate::services::identity::{self, NewUser, UserPatch};

#[laravel::query]
pub struct UserFilter {
    q: Option<String>,
    status: Option<String>,
}

/// User id → source ("LOCAL" or "LDAP"), when the directory integration has added the column.
pub async fn sources() -> laravel::Result<HashMap<String, String>> {
    let columns = db::query!("SELECT name FROM pragma_table_info('users')")
        .select_as::<String>()
        .await?;
    if !columns.iter().any(|c| c == "auth_source") {
        return Ok(HashMap::new());
    }
    let rows = db::query!("SELECT id, auth_source AS source FROM users")
        .select()
        .await?;
    let mut map = HashMap::new();
    for row in rows {
        let source: Option<String> = row.try_get("source")?;
        map.insert(row.try_get::<String>("id")?, source.unwrap_or_default().to_uppercase());
    }
    Ok(map)
}

pub fn roles_label(roles: &[Role]) -> &'static str {
    match (roles.contains(&Role::User), roles.contains(&Role::Admin)) {
        (true, true) => "Kullanıcı + Yönetici",
        (false, true) => "Yönetici",
        (true, false) => "Kullanıcı",
        _ => "—",
    }
}

fn role_key(roles: &[Role]) -> &'static str {
    match (roles.contains(&Role::User), roles.contains(&Role::Admin)) {
        (true, true) => "both",
        (false, true) => "admin",
        _ => "user",
    }
}

fn parse_roles(key: &str) -> Option<Vec<Role>> {
    match key {
        "user" => Some(vec![Role::User]),
        "admin" => Some(vec![Role::Admin]),
        "both" => Some(vec![Role::User, Role::Admin]),
        _ => None,
    }
}

pub fn status_label(status: &str) -> (&'static str, &'static str) {
    match status {
        "ACTIVE" => ("Etkin", "ok"),
        "LOCKED" => ("Kilitli", "warn"),
        "DISABLED" => ("Devre dışı", "err"),
        _ => ("Bilinmiyor", "mute"),
    }
}

/// Folding for the search box only, never for identity or uniqueness: İ, I, ı and i are one letter,
/// so "ismail" finds "İsmail" and "ADMIN" finds "admin".
fn search_fold(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .filter(|c| *c != '\u{307}')
        .map(|c| if c == 'ı' { 'i' } else { c })
        .collect()
}

pub async fn index(Query(filter): Query<UserFilter>, request: Request) -> laravel::Result<Response> {
    let me = actor(&request)?;
    let q = filter.q.unwrap_or_default();
    let status = filter
        .status
        .filter(|s| ["ACTIVE", "LOCKED", "DISABLED"].contains(&s.as_str()))
        .unwrap_or_default();
    let needle = search_fold(q.trim());
    let sources = sources().await?;
    let users = match identity::list_users().await {
        Ok(users) => users,
        Err(_) => return Ok(view("panel::admin.users", data! { section => "users", failed => true }).into_response()),
    };
    // Closed by the directory sync: such an account opens again by itself when the person returns.
    let by_directory = db::query!("SELECT id FROM users WHERE status = 'DISABLED' AND disabled_by = 'ldap'")
        .select_as::<String>()
        .await?;
    let total = users.len();
    let items: Vec<Value> = users
        .into_iter()
        .filter(|u| needle.is_empty() || search_fold(&u.username).contains(&needle) || search_fold(&u.display_name).contains(&needle))
        .filter(|u| status.is_empty() || u.status == status)
        .map(|u| {
            let (label, tone) = status_label(&u.status);
            let ldap = sources.get(&u.id).is_some_and(|s| s == "LDAP");
            json!({
                "id": u.id, "username": u.username, "display_name": u.display_name,
                "roles": roles_label(&u.roles), "role_key": role_key(&u.roles),
                "status": u.status, "status_label": label, "tone": tone,
                "icon": match u.status.as_str() { "ACTIVE" => "user", "LOCKED" => "user-locked", _ => "reject" }, "ldap": ldap, "me": u.id == me,
                "by_directory": by_directory.contains(&u.id),
            })
        })
        .collect();
    let session = request.session()?;
    let old_username: Option<String> = session.get("old_username");
    let old_display: Option<String> = session.get("old_display");
    Ok(view(
        "panel::admin.users",
        data! { section => "users", failed => false, items, total, q, status, old_username, old_display },
    )
    .into_response())
}

#[laravel::input]
struct NewUserForm {
    username: Option<String>,
    display_name: Option<String>,
    password: Option<String>,
    role: Option<String>,
}

pub async fn store(request: Request) -> laravel::Result<Response> {
    let form: NewUserForm = request.parse()?;
    let me = actor(&request)?;
    let username = form.username.unwrap_or_default();
    let display_name = form.display_name.unwrap_or_default();
    let keep = |request: &Request| -> laravel::Result<()> {
        let session = request.session()?;
        session.flash("old_username", &username);
        session.flash("old_display", &display_name);
        Ok(())
    };
    let Some(roles) = parse_roles(form.role.as_deref().unwrap_or("")) else {
        keep(&request)?;
        return back_msg(&request, "/admin/users", "Geçersiz rol seçimi.");
    };
    let input = NewUser {
        username: username.clone(),
        display_name: display_name.clone(),
        password: form.password.unwrap_or_default(),
        roles,
    };
    match identity::create_user(&me, input).await {
        Ok(user) => back_ok(
            &request,
            "/admin/users",
            format!(
                "{} oluşturuldu. Cihaz kaydı için Cihazlar sayfasından kayıt kodu üretin.",
                user.username
            ),
        ),
        Err(error) => {
            keep(&request)?;
            back_err(&request, "/admin/users", &error)
        }
    }
}

#[laravel::input]
struct RoleForm {
    role: Option<String>,
}

pub async fn update_roles(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let form: RoleForm = request.parse()?;
    let Some(roles) = parse_roles(form.role.as_deref().unwrap_or("")) else {
        return back_msg(&request, "/admin/users", "Geçersiz rol seçimi.");
    };
    if sources().await?.get(&id).is_some_and(|s| s == "LDAP") {
        return back_msg(&request, "/admin/users", super::message("ldap_managed"));
    }
    let patch = UserPatch {
        roles: Some(roles),
        ..Default::default()
    };
    match identity::update_user(&actor(&request)?, &id, patch).await {
        Ok(user) => back_ok(
            &request,
            "/admin/users",
            format!("{} rolü güncellendi; açık oturumları kapatıldı.", user.username),
        ),
        Err(error) => back_err(&request, "/admin/users", &error),
    }
}

#[laravel::input]
struct StatusForm {
    status: Option<String>,
}

pub async fn update_status(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let form: StatusForm = request.parse()?;
    let status = form.status.unwrap_or_default();
    if !["ACTIVE", "LOCKED"].contains(&status.as_str()) {
        return back_msg(&request, "/admin/users", "Geçersiz durum.");
    }
    let patch = UserPatch {
        status: Some(status.clone()),
        ..Default::default()
    };
    match identity::update_user(&actor(&request)?, &id, patch).await {
        Ok(user) if status == "LOCKED" => back_ok(
            &request,
            "/admin/users",
            format!(
                "{} kilitlendi; oturumları ve açık aktarımları durduruldu.",
                user.username
            ),
        ),
        Ok(user) => back_ok(&request, "/admin/users", format!("{} kilidi açıldı.", user.username)),
        Err(error) => back_err(&request, "/admin/users", &error),
    }
}

#[laravel::input]
struct PasswordForm {
    password: Option<String>,
}

/// A directory account is refused by the service: its password lives in the directory.
pub async fn update_password(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    let form: PasswordForm = request.parse()?;
    let patch = UserPatch {
        password: Some(form.password.unwrap_or_default()),
        ..Default::default()
    };
    match identity::update_user(&actor(&request)?, &id, patch).await {
        Ok(user) => back_ok(
            &request,
            "/admin/users",
            format!(
                "{} parolası değişti; açık oturumları kapatıldı. Yeni parolayı kullanıcıya ayrı kanaldan iletin.",
                user.username
            ),
        ),
        Err(error) => back_err(&request, "/admin/users", &error),
    }
}

pub async fn destroy_sessions(Params(id): Params<String>, request: Request) -> laravel::Result<Response> {
    match identity::revoke_user_sessions(&actor(&request)?, &id).await {
        Ok(()) => back_ok(&request, "/admin/users", "Kullanıcının tüm oturumları kapatıldı."),
        Err(error) => back_err(&request, "/admin/users", &error),
    }
}
