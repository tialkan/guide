use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use laravel::prelude::*;

use crate::console::serve::Serve;
use crate::http::middleware::api_errors;
use crate::http::middleware::panel::panel_guard;
use crate::routes;
use crate::transfers::cleanup;

laravel::db::migrations!(fn migrations = "database/migrations");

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
        .with_middleware(|middleware, _| {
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
