pub mod panel;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use laravel::http::{Next, Request, Response, middleware};

use crate::services::audit::{self, Event};
use crate::services::support::{ApiErr, ERROR_CODE_HEADER, ERROR_MARKER, tx};

/// Every error under `/api/v1` leaves as the contract `ApiError` body: framework-rendered pages
/// (404/405/413, extractor rejections, panics) are replaced, so no stack trace or path escapes.
/// 401/403/404 refusals are written to the audit chain with the minimum fields (F-08).
#[middleware]
pub async fn api_errors(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with(guide_contracts::API_BASE);
    let mut response = next.run(request).await;
    if !is_api {
        return response;
    }
    let status = response.status();
    let code = response
        .headers_mut()
        .remove(ERROR_CODE_HEADER)
        .and_then(|v| v.to_str().ok().map(str::to_string));
    if status.as_u16() < 400 {
        response.headers_mut().remove(ERROR_MARKER);
        return response;
    }
    let code = code.unwrap_or_else(|| code_for(status).to_string());
    if matches!(status.as_u16(), 401 | 403 | 404) {
        audit_refusal(status, &code).await;
    }
    if response.headers().contains_key(ERROR_MARKER) {
        response.headers_mut().remove(ERROR_MARKER);
        return response;
    }
    let mut replaced = laravel::http::IntoResponse::into_response(ApiErr::new(status, code_for(status)));
    replaced.headers_mut().remove(ERROR_MARKER);
    replaced.headers_mut().remove(ERROR_CODE_HEADER);
    replaced
}

/// At most this many refusal events per minute reach the chain, so a flood of bad requests
/// cannot grow the audit log without bound; the overflow is counted in the next event.
const REFUSALS_PER_MINUTE: u32 = 120;

/// One window per node data directory (several nodes share a process in tests).
/// (window start, events written, events suppressed)
type RefusalWindow = (Instant, u32, u32);
static WINDOWS: LazyLock<Mutex<HashMap<PathBuf, RefusalWindow>>> = LazyLock::new(Default::default);

/// Also used by the panel guard, so panel probes share the budget. No address is written.
async fn audit_refusal(status: StatusCode, code: &str) {
    let suppressed = {
        let mut windows = WINDOWS.lock().unwrap();
        let now = Instant::now();
        let (start, count, dropped) = windows
            .entry(crate::services::support::data_dir())
            .or_insert((now, 0, 0));
        if now.duration_since(*start) >= Duration::from_secs(60) {
            let previous = *dropped;
            (*start, *count, *dropped) = (now, 1, 0);
            Some(previous)
        } else if *count < REFUSALS_PER_MINUTE {
            *count += 1;
            Some(0)
        } else {
            *dropped += 1;
            None
        }
    };
    let Some(suppressed) = suppressed else { return };
    let reason = if suppressed > 0 {
        format!("{}:{code}:+{suppressed}", status.as_u16())
    } else {
        format!("{}:{code}", status.as_u16())
    };
    let _ = tx(async |_| {
        audit::append(Event::new("access.denied").result("denied").reason(reason.as_str())).await?;
        Ok(())
    })
    .await;
}

fn code_for(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 => "invalid_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        408 => "timeout",
        409 => "conflict",
        410 => "gone",
        413 => "too_large",
        415 => "unsupported_media_type",
        422 => "integrity",
        429 => "rate_limited",
        503 => "unavailable",
        507 => "insufficient_storage",
        _ => "internal",
    }
}
