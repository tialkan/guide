use laravel::http::middleware::Timeout;
use laravel::prelude::*;

use crate::http::handlers::{admin, assets, auth, conversations, devices, messages, system, transfers};

/// The handler reads the whole 1 MiB chunk from the network inside this limit, so a slow line needs
/// more than the framework's 30 s, which every other route keeps.
const CHUNK_UPLOAD_SECS: i64 = 120;

/// GUIDE API, mounted without the web/api groups (no session, no CSRF; auth is per request).
pub fn routes(route: &mut Router) {
    // Static panel assets are compiled into the binary (ADR 0007): no dependency on cwd.
    route.get("/assets/{*path}", assets::show);
    route.get("/favicon.ico", assets::favicon);
    // ADR 0005: the issuing CA's CRL, also under /api/v1/pki/crl.
    route.get("/pki/crl", devices::crl);

    route.prefix("/api/v1").group(|route| {
        route.get("/health/live", system::live);
        route.get("/health/ready", system::ready);
        route.get("/metrics", system::metrics);
        route.get("/ws", system::ws);

        route.post("/devices/challenge", devices::challenge);
        route.post("/devices/enroll", devices::enroll);
        route.post("/devices/me/keys", devices::rotate_key);
        route.post("/devices/me/certificate", devices::renew_certificate);
        route.post("/devices/certificate/recover", devices::recover_certificate);
        route.get("/devices/enrollment/{enrollment}", devices::enrollment);
        route.get("/pki/crl", devices::crl);
        route.get("/devices/{device}/keys/{version}", devices::key);
        route.get("/directory", devices::directory);

        route.post("/auth/login", auth::login);
        route.post("/auth/refresh", auth::refresh);
        route.post("/auth/logout", auth::logout);
        route.get("/me", auth::me);
        route.patch("/me/preferences", auth::update_preferences);

        route.get("/transfers", transfers::index);
        route.post("/transfers", transfers::store);
        route.get("/transfers/{transfer}", transfers::show);
        route.put("/transfers/{transfer}/envelope", transfers::put_envelope);
        route.get("/transfers/{transfer}/envelope", transfers::show_envelope);
        route.post("/transfers/{transfer}/route", transfers::route);
        route.post("/transfers/{transfer}/lease", transfers::lease);
        route
            .put("/transfers/{transfer}/chunks/{n}", transfers::put_chunk)
            .middleware(Timeout::after(CHUNK_UPLOAD_SECS.seconds()));
        route.get("/transfers/{transfer}/chunks/{n}", transfers::show_chunk);
        route.post("/transfers/{transfer}/commit", transfers::commit);
        route.post("/transfers/{transfer}/receipt", transfers::store_receipt);
        route.get("/transfers/{transfer}/receipt", transfers::show_receipt);
        route.post("/transfers/{transfer}/cancel", transfers::cancel);
        route.post("/transfers/{transfer}/reject", transfers::reject);

        // Messaging (ADR 0003): paths are guide_contracts::message_api.
        route.get("/conversations", conversations::index);
        route.post("/conversations", conversations::store);
        route.get("/conversations/{conversation}", conversations::show);
        route.patch("/conversations/{conversation}/members", conversations::update_members);
        route.post("/conversations/{conversation}/leave", conversations::leave);
        route.get("/conversations/{conversation}/devices", conversations::devices);
        route.get("/conversations/{conversation}/messages", messages::index);
        route.post("/conversations/{conversation}/messages", messages::store);
        route.get("/messages/pending", messages::pending);
        route.post("/messages/ack", messages::ack);
        route.post("/messages/read", messages::read);
        route.get("/conversations/{conversation}/receipts", messages::receipts);

        route.get("/admin/users", admin::users);
        route.post("/admin/users", admin::store_user);
        route.patch("/admin/users/{user}", admin::update_user);
        route.post("/admin/users/{user}/revoke-sessions", admin::revoke_sessions);
        route.post("/admin/enrollments", admin::store_enrollment);
        route.get("/admin/devices", admin::devices);
        route.patch("/admin/devices/{device}", admin::update_device);
        route.get("/admin/service-keys", admin::service_keys);
        route.post("/admin/service-keys", admin::store_service_key);
        route.delete("/admin/service-keys/{key}", admin::destroy_service_key);
        route.get("/admin/settings", admin::settings);
        route.patch("/admin/settings", admin::update_settings);
        route.get("/admin/dashboard", admin::dashboard);
        route.get("/admin/audit", admin::audit);
        route.get("/admin/ldap", admin::ldap_status);
        route.post("/admin/ldap/test", admin::ldap_test);
        route.post("/admin/ldap/sync", admin::ldap_sync);
        route.get("/admin/enrollments/pending", admin::pending_enrollments);
        route.get("/admin/pki", admin::issuing_ca);

        route.any("/{*rest}", system::not_found);
    });
}
