use axum::http::header;
use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{IntoResponse, Request, Response};
use laravel::prelude::*;

use crate::console::serve::Serve;
use crate::http::middleware::api_errors;
use crate::http::middleware::panel::panel_guard;
use crate::routes;
use crate::transfers::cleanup;

laravel::db::migrations!(fn migrations = "database/migrations");

const MIGRATIONS: &[&str] = include!(concat!(env!("OUT_DIR"), "/migration_names.rs"));

/// Migrations this binary knows and the database has not run. Extra rows (a newer package ran
/// here before) are not listed.
pub(crate) async fn pending_migrations() -> laravel::Result<Vec<&'static str>> {
    let table = laravel::db::query!("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'migrations'")
        .scalar::<i64>()
        .await?;
    let ran = if table == Some(1) {
        laravel::db::query!("SELECT migration FROM migrations")
            .select_as::<String>()
            .await?
    } else {
        Vec::new()
    };
    Ok(MIGRATIONS
        .iter()
        .copied()
        .filter(|name| !ran.iter().any(|r| r == name))
        .collect())
}

/// Error pages for browsers (not `/api/v1`, which has its own contract). The framework looks for
/// `errors.4xx` on disk under APP_BASE_PATH only; the edge's views are compiled in.
fn error_page(response: Response, request: &Request, debug: bool) -> Response {
    let status = response.status();
    if request.path().starts_with(guide_contracts::API_BASE)
        || request.expects_json()
        || (debug && status.is_server_error())
    {
        return response;
    }
    let name = match status.as_u16() {
        400..=499 => "panel::errors.4xx",
        500..=599 => "panel::errors.5xx",
        _ => return response,
    };
    if !laravel::view::exists(name) {
        return response;
    }
    match laravel::view::view(name, data! { status => status.as_u16() }).render() {
        Ok(page) => {
            let mut page = (status, page).into_response();
            for (name, value) in response.headers() {
                if name != header::CONTENT_TYPE && name != header::CONTENT_LENGTH {
                    page.headers_mut().append(name.clone(), value.clone());
                }
            }
            page
        }
        Err(error) => {
            tracing::error!(%error, view = name, "error page could not be rendered");
            response
        }
    }
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_schema(laravel::db::schema!("database/schema"))
        .booted(|_| async { crate::services::node_lock::hold_for_process() })
        .with_commands(|commands, _| {
            commands.add::<Serve>();
        })
        .with_ticks(|ticks, _| {
            ticks
                .every(
                    (cleanup::INTERVAL_SECS as i64).seconds(),
                    async || -> laravel::Result<()> {
                        if cleanup::enabled() {
                            cleanup::run_once().await?;
                        }
                        Ok(())
                    },
                )
                .name("guide-cleanup")
                .immediately();
            ticks
                .every(1.seconds(), async || -> laravel::Result<()> {
                    crate::transfers::enforce_route_timers().await?;
                    Ok(())
                })
                .name("guide-route-timers");
        })
        .with_config(|config, _| {
            // Panel cookie (4.1.6): Secure, HttpOnly, SameSite=Strict, only under /admin.
            let session = &mut config.session;
            if session.driver == laravel::config::session::Driver::Cookie {
                // A cookie-held session cannot be revoked server-side.
                session.driver = laravel::config::session::Driver::Database;
            }
            session.secure = Some(true);
            session.http_only = true;
            session.same_site = laravel::cookie::SameSite::Strict;
            session.path = "/admin".into();
            session.cookie = "guide_panel".into();
            session.lifetime = std::time::Duration::from_secs(10 * 60).into();
        })
        .with_views(|views, _| {
            views.namespace("panel", laravel::embed!("resources/views"));
        })
        .with_errors(|errors, config| {
            let debug = config.app.debug;
            errors.respond(move |response, _, request| error_page(response, request, debug));
        })
        .with_middleware(|middleware, _| {
            // No form or client overrides the method, and this middleware reads the whole form
            // body before the network and certificate checks.
            middleware.remove::<laravel::http::middleware::SpoofMethods>();
            middleware.append(api_errors);
            middleware.append(panel_guard);
            // `/admin` runs its own stricter check (token on every POST, plus Origin), see panel_session.
            middleware.replace(laravel::http::middleware::PreventRequestForgery::new().except(["admin", "admin/*"]));
        })
        .with_routing(|routing, _| {
            routing
                .web(routes::web::routes)
                .routes(routes::guide::routes)
                .health("/up");
        })
}

pub fn create() -> Application {
    configure().create()
}
