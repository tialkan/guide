use laravel::prelude::*;

use crate::http::handlers::panel::{audit, devices, overview, service_keys, session, settings, users};
use crate::http::middleware::panel::panel_session;

/// Server-rendered admin panel routes (A5). Runs in the `web` group (session, cookies, CSRF);
/// `panel_guard` (global) has already checked the admin certificate, CIDR and Origin.
pub fn routes(route: &mut Router) {
    route.prefix("/admin").middleware(panel_session).group(|route| {
        route.get("/login", session::create);
        route.post("/login", session::store);
        route.post("/logout", session::destroy);

        route.get("/", overview::index);
        route.get("/transfers", overview::transfers);

        route.get("/users", users::index);
        route.post("/users", users::store);
        route.post("/users/{user}/roles", users::update_roles);
        route.post("/users/{user}/status", users::update_status);
        route.post("/users/{user}/password", users::update_password);
        route.post("/users/{user}/sessions", users::destroy_sessions);

        route.get("/devices", devices::index);
        route.post("/devices/{device}/approve", devices::approve);
        route.post("/devices/{device}/revoke", devices::revoke);
        route.post("/enrollments", devices::store_enrollment);

        route.get("/settings", settings::index);
        route.post("/settings", settings::update);
        route.post("/settings/ldap/test", settings::test_ldap);
        route.post("/settings/ldap/sync", settings::sync_ldap);

        route.get("/service-keys", service_keys::index);
        route.post("/service-keys", service_keys::store);
        route.post("/service-keys/{key}/revoke", service_keys::destroy);

        route.get("/audit", audit::index);

        route.get("/{*rest}", session::missing);
    });
}
