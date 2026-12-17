use laravel::config;
use laravel::config::cors::{Allowed, Cors};
use laravel::time::ToSpan;

/// F-19: no path answers cross-origin requests. The API's callers are native clients over
/// mTLS (no browser, so no CORS), and the panel is same-origin with its own Origin check.
#[config::section]
fn cors() -> Cors {
    Cors {
        paths: Vec::new(),
        methods: Allowed::Any,
        origins: Allowed::only(Vec::<String>::new()),
        origin_patterns: Vec::new(),
        headers: Allowed::Any,
        exposed_headers: Vec::new(),
        max_age: Some(0.seconds().into()),
        credentials: false,
    }
}
