use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use laravel::prelude::*;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/public_assets.rs"));
}

/// The bytes of `public/<path>` compiled into the binary (ADR 0007).
pub fn find(path: &str) -> Option<&'static [u8]> {
    embedded::FILES
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, bytes)| *bytes)
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "ttf" => "font/ttf",
        "woff2" => "font/woff2",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "webp" => "image/webp",
        "js" => "text/javascript; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Icons, textures and fonts never change under a name (a new file gets a new name), so they are
/// cached for a year; the stylesheet and script keep a short lifetime.
fn cache_control(path: &str) -> &'static str {
    if ["assets/icons/", "assets/textures/", "assets/fonts/"]
        .iter()
        .any(|dir| path.starts_with(dir))
    {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    }
}

pub fn serve(path: &str) -> Response {
    match find(path) {
        Some(bytes) => (
            [
                (header::CONTENT_TYPE, content_type(path)),
                (header::CACHE_CONTROL, cache_control(path)),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            bytes,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn show(Params(path): Params<String>) -> Response {
    serve(&format!("assets/{path}"))
}

pub async fn favicon() -> Response {
    serve("favicon.ico")
}
