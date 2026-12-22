//! Retention (F-06, `docs/security/retention.md`): audit periods older than
//! `audit_retention_days` are archived under a signed period close; disposal records and
//! receipts are kept for their periods and removed only afterwards, under a permit row the
//! append-only triggers check.

use laravel::db;
use serde::Serialize;

use super::audit::{self, Event};
use super::settings;
use super::support::{ApiResult, tx};

const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RetentionReport {
    pub audit_archived: Option<(i64, i64)>,
    pub disposal_records_removed: u64,
    pub receipts_removed: u64,
}

/// One pass at `now_ms` (injected by tests; the worker passes the edge clock).
pub async fn enforce(now_ms: i64) -> ApiResult<RetentionReport> {
    let policy = settings::current().await?;
    let audit_archived = audit::close_period(now_ms - policy.audit_retention_days * DAY_MS).await?;
    let disposal_records_removed = purge("disposal", now_ms - policy.disposal_retention_days * DAY_MS).await?;
    let receipts_removed = purge("receipt", now_ms - policy.receipt_retention_days * DAY_MS).await?;
    Ok(RetentionReport {
        audit_archived,
        disposal_records_removed,
        receipts_removed,
    })
}

async fn purge(kind: &'static str, cutoff: i64) -> ApiResult<u64> {
    // Usually nothing is due: the pass runs every 30 s and must not write then.
    let due = match kind {
        "disposal" => {
            db::query!("SELECT EXISTS (SELECT 1 FROM disposal_records WHERE created_at < {cutoff})")
                .scalar::<i64>()
                .await?
        }
        _ => {
            db::query!("SELECT EXISTS (SELECT 1 FROM receipts WHERE received_at < {cutoff})")
                .scalar::<i64>()
                .await?
        }
    };
    if due != Some(1) {
        return Ok(0);
    }
    tx(async |_| {
        db::query!("INSERT OR REPLACE INTO retention_permits (kind, cutoff) VALUES ({kind}, {cutoff})")
            .insert()
            .await?;
        let removed = match kind {
            "disposal" => {
                db::query!("DELETE FROM disposal_records WHERE created_at < {cutoff}")
                    .delete()
                    .await?
            }
            _ => {
                db::query!("DELETE FROM receipts WHERE received_at < {cutoff}")
                    .delete()
                    .await?
            }
        };
        db::query!("DELETE FROM retention_permits WHERE kind = {kind}")
            .delete()
            .await?;
        if removed > 0 {
            let reason = format!("{kind}:{removed}");
            audit::append(Event::new("retention.purge").actor("system").reason(reason.as_str())).await?;
        }
        Ok(removed)
    })
    .await
}
