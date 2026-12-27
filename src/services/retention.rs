//! Retention (F-06, `docs/security/retention.md`): audit periods older than
//! `audit_retention_days` are archived under a signed period close; disposal records and
//! receipts are kept for their periods and removed only afterwards, under a permit row the
//! append-only triggers check. Short-lived rows leave a daily total in the audit chain.

use laravel::db;
use serde::Serialize;

use super::audit::{self, Event};
use super::settings;
use super::support::{ApiResult, now_ms, tx};

const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RetentionReport {
    pub audit_archived: Option<(i64, i64)>,
    pub disposal_records_removed: u64,
    pub receipts_removed: u64,
}

/// One pass at `now` (injected by tests; the worker passes the edge clock).
pub async fn enforce(now: i64) -> ApiResult<RetentionReport> {
    let policy = settings::current().await?;
    let audit_archived = audit::close_period(now - policy.audit_retention_days * DAY_MS).await?;
    let disposal_records_removed = purge("disposal", now - policy.disposal_retention_days * DAY_MS).await?;
    let receipts_removed = purge("receipt", now - policy.receipt_retention_days * DAY_MS).await?;
    Ok(RetentionReport {
        audit_archived,
        disposal_records_removed,
        receipts_removed,
    })
}

async fn purge(kind: &'static str, cutoff: i64) -> ApiResult<u64> {
    // Rows are added in time order, so the first one is due first. Usually it is not, and the pass
    // must then neither write nor read the whole table.
    let oldest = match kind {
        "disposal" => {
            db::query!("SELECT created_at FROM disposal_records ORDER BY id LIMIT 1")
                .scalar::<i64>()
                .await?
        }
        _ => {
            db::query!("SELECT received_at FROM receipts ORDER BY rowid LIMIT 1")
                .scalar::<i64>()
                .await?
        }
    };
    if oldest.is_none_or(|at| at >= cutoff) {
        return Ok(0);
    }
    tx(async |_| {
        db::query!("INSERT OR REPLACE INTO retention_permits (kind, cutoff) VALUES ({kind}, {cutoff})")
            .insert()
            .await?;
        let removed = match kind {
            "disposal" => {
                db::query!(
                    "DELETE FROM disposal_records WHERE id < COALESCE(
                        (SELECT id FROM disposal_records WHERE created_at >= {cutoff} ORDER BY id LIMIT 1), 9223372036854775807)"
                )
                .delete()
                .await?
            }
            _ => {
                db::query!(
                    "DELETE FROM receipts WHERE rowid < COALESCE(
                        (SELECT rowid FROM receipts WHERE received_at >= {cutoff} ORDER BY rowid LIMIT 1), 9223372036854775807)"
                )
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

/// Add `count` deleted rows of `class` to the day's total. Call inside the deleting transaction:
/// the total then never misses a deletion, and an idle pass writes nothing.
pub async fn count_purged(class: &'static str, count: u64) -> laravel::Result<()> {
    if count == 0 {
        return Ok(());
    }
    let (day, count) = (now_ms() / DAY_MS, count as i64);
    db::query!(
        "INSERT INTO purge_counts (class, day, count) VALUES ({class}, {day}, {count})
         ON CONFLICT(class) DO UPDATE SET count = count + excluded.count"
    )
    .insert()
    .await?;
    Ok(())
}

/// Write each total of an earlier day to the audit chain as `<class>:<rows>` and start a new one.
/// The worker runs every 30 s; one event per pass would drown the log.
pub async fn report_purges() -> ApiResult<()> {
    let today = now_ms() / DAY_MS;
    let waiting = db::query!("SELECT COUNT(*) FROM purge_counts WHERE day != {today}")
        .scalar::<i64>()
        .await?;
    if waiting == Some(0) {
        return Ok(());
    }
    tx(async |_| {
        let rows = db::query!("SELECT class, count FROM purge_counts WHERE day != {today} ORDER BY class")
            .select()
            .await?;
        for row in rows {
            let reason = format!("{}:{}", row.try_get::<String>("class")?, row.try_get::<i64>("count")?);
            audit::append(Event::new("retention.purge").actor("system").reason(reason.as_str())).await?;
        }
        db::query!("DELETE FROM purge_counts WHERE day != {today}")
            .delete()
            .await?;
        Ok(())
    })
    .await
}
