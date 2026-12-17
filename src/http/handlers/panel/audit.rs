//! Read-only, masked, cursor-paged audit view (4.3, F-16). The chain is verified only on request
//! and the result is reused for a minute, so paging cannot re-verify the whole chain each time.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use laravel::db;
use laravel::http::{IntoResponse, Response};
use laravel::prelude::*;
use laravel::time::{civil::Date, tz::TimeZone};
use serde_json::{Value, json};

use super::{int, local, mask};
use crate::services::audit;
use crate::services::support::data_dir;

const PAGE: i64 = 50;
const VERIFY_REUSE: Duration = Duration::from_secs(60);

static VERIFIED: LazyLock<Mutex<HashMap<PathBuf, (Instant, Value)>>> = LazyLock::new(Default::default);

#[laravel::query]
pub struct AuditQuery {
    from: Option<String>,
    to: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    result: Option<String>,
    transfer: Option<String>,
    before: Option<i64>,
    verify: Option<String>,
}

fn day_start(text: &Option<String>) -> Option<i64> {
    let date: Date = text.as_deref()?.parse().ok()?;
    Some(
        date.to_zoned_datetime(TimeZone::system())
            .ok()?
            .timestamp()
            .as_millisecond(),
    )
}

#[derive(db::FromRow)]
struct AuditRow {
    seq: i64,
    at: i64,
    kind: String,
    event: String,
}

fn masked(value: Option<&Value>) -> String {
    value.and_then(Value::as_str).map(mask).unwrap_or_else(|| "—".into())
}

async fn chain(run: bool) -> laravel::Result<Option<Value>> {
    let key = data_dir();
    if let Some((at, value)) = VERIFIED.lock().unwrap().get(&key)
        && at.elapsed() < VERIFY_REUSE
    {
        return Ok(Some(value.clone()));
    }
    if !run {
        return Ok(None);
    }
    let report = audit::verify(None).await?;
    let value = json!({
        "ok": report.ok(), "events": int(report.events),
        "checkpoint": report.checkpoint_seq.map(int),
        "problems": report.problems.len(),
        "at": local(crate::services::support::now_ms(), true),
    });
    VERIFIED.lock().unwrap().insert(key, (Instant::now(), value.clone()));
    Ok(Some(value))
}

pub async fn index(Query(query): Query<AuditQuery>) -> laravel::Result<Response> {
    let from = day_start(&query.from).unwrap_or(0);
    let to = day_start(&query.to).map(|t| t + 86_400_000).unwrap_or(i64::MAX);
    let kind = query.kind.clone().unwrap_or_default();
    let result = query.result.clone().filter(|r| r.len() <= 32).unwrap_or_default();
    let transfer = query.transfer.clone().map(|t| t.trim().to_string()).unwrap_or_default();
    let before = query.before.unwrap_or(i64::MAX);
    let limit = PAGE + 1;
    let rows = db::query!(
        "SELECT seq, at, type AS kind, event FROM audit_events
         WHERE seq < {before} AND at >= {from} AND at < {to}
           AND ({kind} = '' OR type = {kind})
           AND ({transfer} = '' OR transfer_ref = {transfer})
           AND ({result} = '' OR COALESCE(json_extract(event, '$.result'), 'ok') = {result})
         ORDER BY seq DESC LIMIT {limit}"
    )
    .select_as::<AuditRow>()
    .await;
    let Ok(mut rows) = rows else {
        return Ok(view("panel::admin.audit", data! { section => "audit", failed => true }).into_response());
    };
    let next = if rows.len() as i64 > PAGE {
        rows.truncate(PAGE as usize);
        rows.last().map(|r| r.seq)
    } else {
        None
    };
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let event: Value = serde_json::from_str(&row.event).unwrap_or(Value::Null);
            let outcome = event["result"].as_str().unwrap_or("ok").to_string();
            let tone = match outcome.as_str() {
                "ok" => "ok",
                "denied" => "err",
                _ => "warn",
            };
            let reason = event["reasonCode"].as_str().map(|r| {
                if r.parse::<uuid::Uuid>().is_ok() {
                    mask(r)
                } else {
                    r.to_string()
                }
            });
            json!({
                "seq": int(row.seq), "at": local(row.at, true), "type": row.kind, "result": outcome, "tone": tone,
                "actor": masked(event.get("actorRef")), "device": masked(event.get("deviceRef")),
                "transfer": masked(event.get("transferRef")), "reason": reason.unwrap_or_else(|| "—".into()),
            })
        })
        .collect();
    let types = db::query!("SELECT DISTINCT type FROM audit_events ORDER BY type")
        .select_as::<String>()
        .await?;
    let chain = chain(query.verify.is_some()).await?;
    let filters = json!({
        "from": query.from, "to": query.to, "type": kind, "result": result, "transfer": transfer,
    });
    let paged = query.before.is_some();
    Ok(view(
        "panel::admin.audit",
        data! { section => "audit", failed => false, items, next, types, chain, filters, paged },
    )
    .into_response())
}
