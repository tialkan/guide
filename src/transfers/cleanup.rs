//! Cleanup worker (≤60 s tick) and start-up reconciliation (sections 6.2.3–6.2.5).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use guide_contracts::TransferState as S;
use laravel::db;
use serde::Serialize;

use super::{Transfer, clock, load, settle, store};
use crate::services::audit::{self, Event};
use crate::services::retention::count_purged;
use crate::services::support::{ApiResult, data_dir, now_ms, tx};

static LAST_RUN: LazyLock<Mutex<HashMap<PathBuf, i64>>> = LazyLock::new(Default::default);

/// Last successful worker run (ms) for this node's data directory, for readiness.
pub fn last_run() -> i64 {
    LAST_RUN.lock().unwrap().get(&data_dir()).copied().unwrap_or(0)
}
pub const INTERVAL_SECS: u64 = 30;

static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Whether the periodic worker runs in this process (`serve --no-cleanup` turns it off).
pub fn enabled() -> bool {
    ENABLED.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_enabled(on: bool) {
    ENABLED.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Fold the WAL into the main file and truncate it, so overwritten pages (secure_delete) are
/// not kept in the log. Returns an error when readers kept the checkpoint from completing.
pub async fn checkpoint_wal() -> laravel::Result<()> {
    let row = db::query!("PRAGMA wal_checkpoint(TRUNCATE)").select_one().await?;
    let busy: i64 = match row {
        Some(row) => row.try_get::<i64>("busy").unwrap_or(1),
        None => 0,
    };
    if busy != 0 {
        return Err(laravel::Error::from(std::io::Error::other("wal checkpoint busy")));
    }
    Ok(())
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanupReport {
    pub expired: usize,
    pub leases_released: usize,
    pub disposed: usize,
    pub retried: usize,
    pub messages_purged: usize,
    pub reads_purged: u64,
}

/// One worker pass, delivering the hints it produced to this process's sockets.
pub async fn run_once() -> ApiResult<CleanupReport> {
    let report = sweep().await;
    super::flush_notifications().await;
    audit::verify_daily();
    report
}

/// Expire, release dead leases, dispose terminal transfers, checkpoint audit. Hints stay in the
/// outbox: a console process has no sockets, and marking them delivered there would lose them.
pub async fn sweep() -> ApiResult<CleanupReport> {
    let mut report = CleanupReport {
        expired: expire_due().await?,
        ..Default::default()
    };
    report.leases_released = release_dead_leases().await?;
    dispose_pending(BUDGET, &mut report).await?;
    // Everything below deletes by age, so it waits while the system clock is in doubt.
    let clock_ok = !clock::paused();
    if clock_ok {
        report.messages_purged = crate::services::messaging::purge_due().await?;
    }
    record_physical().await?;
    if clock_ok {
        // First, so that what follows counts towards today.
        crate::services::retention::report_purges().await?;
        report.reads_purged = crate::services::messaging::purge_expired_reads().await?;
        prune_ephemeral().await?;
        if retention_due() {
            prune_ended_sessions().await?;
            crate::services::retention::enforce(now_ms()).await?;
            retention_done();
        }
    }
    if clock_ok {
        crate::services::auth::report_ended_locks().await?;
        crate::services::health::check_expiries().await?;
    }
    maybe_checkpoint().await?;
    clock::record();
    LAST_RUN.lock().unwrap().insert(data_dir(), now_ms());
    Ok(report)
}

/// How long one pass may dispose of content before its other work gets its turn.
const BUDGET: Duration = Duration::from_secs(10);
const JOBS_PER_BATCH: i64 = 100;

/// Run the waiting cleanup jobs until none is left or `budget` is used up. Transfers with chunks on
/// this disk come first: their quota and content wait for it, while a flood of transfers cancelled
/// before any upload leaves nothing but rows. A job that fails waits for the next pass.
async fn dispose_pending(budget: Duration, report: &mut CleanupReport) -> ApiResult<()> {
    let started = Instant::now();
    for with_chunks in [true, false] {
        let mut after = 0;
        loop {
            let jobs = db::query!(
                "SELECT o.id, o.transfer_id FROM outbox o WHERE o.kind = 'cleanup' AND o.state IN ('PENDING','RETRY') AND o.id > {after}
                 AND EXISTS (SELECT 1 FROM chunks c WHERE c.transfer_id = o.transfer_id) = {with_chunks}
                 ORDER BY o.id LIMIT {JOBS_PER_BATCH}"
            )
            .select()
            .await?;
            let last = (jobs.len() as i64) < JOBS_PER_BATCH;
            for row in jobs {
                if started.elapsed() >= budget {
                    return Ok(());
                }
                let (job, transfer): (i64, String) = (row.try_get("id")?, row.try_get("transfer_id")?);
                after = job;
                match dispose(job, &transfer).await {
                    Ok(()) => report.disposed += 1,
                    Err(error) => {
                        report.retried += 1;
                        let (now, message) = (now_ms(), error.to_string().chars().take(200).collect::<String>());
                        db::query!(
                            "UPDATE outbox SET state = 'RETRY', attempts = attempts + 1, last_error = {message}, updated_at = {now} WHERE id = {job}"
                        )
                        .update()
                        .await?;
                    }
                }
            }
            if last {
                break;
            }
        }
    }
    Ok(())
}

const RETENTION_EVERY_MS: i64 = 3_600_000;

/// Last retention pass per data directory: its checks read tables that only grow, and periods
/// counted in days gain nothing from a look every 30 s.
static LAST_RETENTION: LazyLock<Mutex<HashMap<PathBuf, i64>>> = LazyLock::new(Default::default);

fn retention_due() -> bool {
    LAST_RETENTION
        .lock()
        .unwrap()
        .get(&data_dir())
        .is_none_or(|last| (now_ms() - last).abs() >= RETENTION_EVERY_MS)
}

fn retention_done() {
    LAST_RETENTION.lock().unwrap().insert(data_dir(), now_ms());
}

/// Expire every open transfer whose TTL has passed. The open states are listed (not the terminal
/// ones excluded) so that the (state, expires_at) index applies.
pub async fn expire_due() -> ApiResult<usize> {
    let now = now_ms();
    let ids = db::query!(
        "SELECT id FROM transfers WHERE expires_at <= {now}
         AND state IN ('PREPARING','NEGOTIATING','DIRECT','UPLOADING','QUEUED','DOWNLOADING')"
    )
    .select_as::<String>()
    .await?;
    expire(ids).await
}

/// As [`expire_due`], for the transfers `user` sent or receives.
pub(super) async fn expire_due_of(user: &str) -> ApiResult<usize> {
    let now = now_ms();
    let ids = db::query!(
        "SELECT id FROM transfers WHERE (sender_user_id = {user} OR recipient_user_id = {user}) AND expires_at <= {now}
         AND state IN ('PREPARING','NEGOTIATING','DIRECT','UPLOADING','QUEUED','DOWNLOADING')"
    )
    .select_as::<String>()
    .await?;
    expire(ids).await
}

async fn expire(ids: Vec<String>) -> ApiResult<usize> {
    if clock::paused() {
        return Ok(0);
    }
    let count = ids.len();
    for id in ids {
        tx(async |_| {
            if let Some(t) = load(&id).await? {
                settle(t).await?;
            }
            Ok(())
        })
        .await?;
    }
    Ok(count)
}

/// DOWNLOADING with an expired lease returns to QUEUED (partial progress kept client-side).
async fn release_dead_leases() -> ApiResult<usize> {
    let now = now_ms();
    let ids = db::query!(
        "SELECT t.id FROM transfers t WHERE t.state = 'DOWNLOADING'
         AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.transfer_id = t.id AND l.active = 1 AND l.expires_at > {now})"
    )
    .select_as::<String>()
    .await?;
    let mut count = 0;
    for id in ids {
        count += usize::from(release_dead_lease(&id).await?);
    }
    db::query!("UPDATE leases SET active = 0 WHERE active = 1 AND expires_at <= {now} AND kind = 'direct'")
        .update()
        .await?;
    Ok(count)
}

/// Return one DOWNLOADING transfer to the queue, unless its lease was renewed after it was selected.
pub async fn release_dead_lease(id: &str) -> ApiResult<bool> {
    tx(async |_| {
        let Some(t) = load(id).await? else { return Ok(false) };
        if t.state() != S::Downloading {
            return Ok(false);
        }
        let now = now_ms();
        let live =
            db::query!("SELECT COUNT(*) FROM leases WHERE transfer_id = {id} AND active = 1 AND expires_at > {now}")
                .scalar::<i64>()
                .await?
                .unwrap_or(0);
        if live > 0 {
            return Ok(false);
        }
        db::query!("UPDATE leases SET active = 0 WHERE transfer_id = {id} AND active = 1")
            .update()
            .await?;
        super::transition(&t, S::Queued, t.route(), Some("LEASE_EXPIRED"), None).await?;
        Ok(true)
    })
    .await
}

/// PENDING → RUNNING → DONE only after deletion is verified on disk.
async fn dispose(job: i64, transfer: &str) -> ApiResult<()> {
    let now = now_ms();
    db::query!("UPDATE outbox SET state = 'RUNNING', updated_at = {now} WHERE id = {job}")
        .update()
        .await?;
    db::query!("UPDATE transfers SET cleanup_state = 'RUNNING' WHERE id = {transfer}")
        .update()
        .await?;
    let keys = db::query!("SELECT object_key FROM chunks WHERE transfer_id = {transfer}")
        .select_as::<String>()
        .await?;
    let bytes = db::query!("SELECT COALESCE(SUM(cipher_len), 0) FROM chunks WHERE transfer_id = {transfer}")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let owned = (transfer.to_string(), keys.clone());
    let verified = laravel::task::spawn_blocking(move || -> std::io::Result<bool> {
        let mut gone = true;
        for key in &owned.1 {
            gone &= store::remove(key)?;
        }
        store::remove_transfer_dir(&owned.0)?;
        Ok(gone && owned.1.iter().all(|k| !store::exists(k)))
    })
    .await
    .map_err(|_| crate::services::support::ApiErr::internal())?
    .map_err(laravel::Error::from)?;
    if !verified {
        return Err(laravel::Error::from(std::io::Error::other("objects still present")).into());
    }
    let objects = keys.len() as i64;
    // One transaction: ciphertext rows, the envelope body (wrapped DEK), every content-bearing
    // replay record (idempotency responses, delivered notifications) and the evidence for them.
    // The files went first: a crash before this commit repeats the job with the chunk rows, and
    // so the counts, still there. `record_physical` completes the record.
    tx(async |_| {
        db::query!("DELETE FROM chunks WHERE transfer_id = {transfer}")
            .delete()
            .await?;
        db::query!("UPDATE envelopes SET body = NULL, purged_at = {now} WHERE transfer_id = {transfer}")
            .update()
            .await?;
        db::query!("DELETE FROM idempotency WHERE transfer_id = {transfer}")
            .delete()
            .await?;
        db::query!("DELETE FROM outbox WHERE kind = 'notify' AND state = 'DONE' AND transfer_id = {transfer}")
            .delete()
            .await?;
        db::query!(
            "UPDATE reservations SET released_at = {now} WHERE transfer_id = {transfer} AND released_at IS NULL"
        )
        .update()
        .await?;
        db::query!("UPDATE leases SET active = 0 WHERE transfer_id = {transfer} AND active = 1")
            .update()
            .await?;
        db::query!(
            "INSERT INTO disposal_records (subject_kind, transfer_id, method, objects, bytes, verified, result, created_at)
             VALUES ('transfer', {transfer}, 'chunk files unlink+fsync, verified absent; envelope body and wrapped key nulled; replay records deleted',
                     {objects}, {bytes}, 1, 'DONE', {now})"
        )
        .insert()
        .await?;
        db::query!("UPDATE transfers SET cleanup_state = 'DONE' WHERE id = {transfer}").update().await?;
        db::query!("UPDATE outbox SET state = 'DONE', done_at = {now}, updated_at = {now} WHERE id = {job}").update().await?;
        audit::append(Event::new("transfer.disposed").transfer(transfer).reason("PHYSICAL_PENDING")).await?;
        Ok(())
    })
    .await
}

/// Physical evidence is separate (section 6.2.5): secure_delete zeroed the freed cells, the
/// checkpoint removes the old page images from the WAL. Completes every record committed before
/// the checkpoint, including those an interrupted pass left open; a busy checkpoint leaves them
/// for the next pass.
async fn record_physical() -> ApiResult<()> {
    let last = db::query!("SELECT MAX(id) FROM disposal_records WHERE physical_method IS NULL")
        .scalar::<Option<i64>>()
        .await?
        .flatten();
    let Some(last) = last else { return Ok(()) };
    if let Err(error) = checkpoint_wal().await {
        tracing::warn!(error = %error, "physical disposal evidence postponed to the next pass");
        return Ok(());
    }
    let method = PHYSICAL_METHOD;
    tx(async |_| {
        db::query!(
            "UPDATE disposal_records SET physical_method = {method}, physical_verified = 1
             WHERE physical_method IS NULL AND id <= {last}"
        )
        .update()
        .await?;
        audit::append(Event::new("disposal.physical").reason("PHYSICAL_OK")).await?;
        Ok(())
    })
    .await
}

/// What the physical step does and does not prove (stored with every disposal record).
pub const PHYSICAL_METHOD: &str = "sqlite secure_delete=ON + wal_checkpoint(TRUNCATE) succeeded; file blocks unlinked (SSD/NVMe media erasure not proven)";

/// Short-lived technical rows with no evidential value (F-06, partial): used/expired
/// challenges, delivered hints and stale login counters. Other record classes wait for the
/// institution-approved periods in `docs/security/retention.md`.
async fn prune_ephemeral() -> ApiResult<()> {
    let now = now_ms();
    let (day, hour) = (now - 86_400_000, now - 3_600_000);
    db::query!("DELETE FROM outbox WHERE kind = 'notify' AND state = 'DONE' AND done_at < {hour}")
        .delete()
        .await?;
    // The framework's own clean-up of its table runs only by chance on a request. The rows hold the
    // administrator's address and browser.
    let idle = laravel::now()
        .timestamp()
        .checked_sub(*laravel::config().session.lifetime)
        .map_err(laravel::Error::from)?;
    tx(async |_| {
        let challenges = db::query!("DELETE FROM challenges WHERE expires_at < {day}")
            .delete()
            .await?;
        count_purged("challenges", challenges).await?;
        let failures = db::query!(
            "DELETE FROM login_failures WHERE updated_at < {day} AND (locked_until IS NULL OR locked_until < {now})"
        )
        .delete()
        .await?;
        count_purged("login_failures", failures).await?;
        let sessions = db::query!("DELETE FROM sessions WHERE last_activity < {idle}")
            .delete()
            .await?;
        count_purged("panel_sessions", sessions).await
    })
    .await
}

/// Ended sessions: refresh tokens go at once (reuse detection only protects a live session), the
/// session row stays 30 days for questions about who was signed in.
async fn prune_ended_sessions() -> ApiResult<()> {
    let now = now_ms();
    let month = now - 30 * 86_400_000;
    tx(async |_| {
        db::query!(
            "DELETE FROM refresh_tokens WHERE session_id IN
             (SELECT id FROM auth_sessions WHERE revoked_at IS NOT NULL OR expires_at <= {now})"
        )
        .delete()
        .await?;
        let sessions = db::query!("DELETE FROM auth_sessions WHERE revoked_at < {month} OR expires_at < {month}")
            .delete()
            .await?;
        count_purged("auth_sessions", sessions).await
    })
    .await
}

async fn maybe_checkpoint() -> ApiResult<()> {
    let head = db::query!("SELECT COALESCE(MAX(seq), 0) FROM audit_events")
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
    let last = db::query!("SELECT seq, created_at FROM checkpoints ORDER BY id DESC LIMIT 1")
        .select_one()
        .await?;
    let due = match last {
        None => head > 0,
        Some(row) => row.try_get::<i64>("seq")? < head && now_ms() - row.try_get::<i64>("created_at")? > 600_000,
    };
    if due {
        audit::checkpoint().await?;
    }
    Ok(())
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileReport {
    pub temp_files_removed: usize,
    pub orphan_objects_removed: usize,
    pub missing_chunks: usize,
    pub failed_transfers: usize,
    pub leases_closed: u64,
    pub jobs_requeued: u64,
}

/// Start-up reconciliation of disk and database after a crash or restart.
pub async fn reconcile() -> ApiResult<ReconcileReport> {
    let mut report = ReconcileReport {
        temp_files_removed: store::clear_tmp() + crate::services::backup::clear_stale_copies(),
        ..Default::default()
    };
    let known: std::collections::HashSet<String> = db::query!("SELECT object_key FROM chunks")
        .select_as::<String>()
        .await?
        .into_iter()
        .collect();
    for key in store::all_keys() {
        if !known.contains(&key) && store::remove(&key).unwrap_or(false) {
            report.orphan_objects_removed += 1;
        }
    }
    // A closed transfer's chunk rows belong to its cleanup job, which counts them for the disposal
    // record: its files may already be unlinked.
    let rows = db::query!(
        "SELECT c.transfer_id, c.idx, c.object_key FROM chunks c JOIN transfers t ON t.id = c.transfer_id
         WHERE t.state NOT IN ('DELIVERED','EXPIRED','CANCELLED','REJECTED','FAILED')"
    )
    .select()
    .await?;
    let mut broken = std::collections::BTreeSet::new();
    for row in rows {
        let key: String = row.try_get("object_key")?;
        if !store::exists(&key) {
            let (transfer, idx): (String, i64) = (row.try_get("transfer_id")?, row.try_get("idx")?);
            db::query!("DELETE FROM chunks WHERE transfer_id = {transfer} AND idx = {idx}")
                .delete()
                .await?;
            report.missing_chunks += 1;
            broken.insert(transfer);
        }
    }
    for id in broken {
        tx(async |_| {
            let Some(t): Option<Transfer> = load(&id).await? else {
                return Ok(());
            };
            if matches!(t.state(), S::Queued | S::Downloading) {
                super::transition(&t, S::Failed, t.route(), Some("CHUNK_LOST"), None).await?;
                report.failed_transfers += 1;
            }
            Ok(())
        })
        .await?;
    }
    let now = now_ms();
    report.leases_closed = db::query!("UPDATE leases SET active = 0 WHERE active = 1 AND expires_at <= {now}")
        .update()
        .await?;
    report.jobs_requeued = db::query!("UPDATE outbox SET state = 'RETRY', updated_at = {now} WHERE state = 'RUNNING'")
        .update()
        .await?;
    tx(async |_| {
        audit::append(Event::new("node.reconcile").reason(Some(if report.missing_chunks > 0 {
            "CHUNK_LOST"
        } else {
            "CLEAN"
        })))
        .await?;
        Ok(())
    })
    .await?;
    Ok(report)
}

/// After `backup:restore` (guide 9): the backup carries no queue content, so every open
/// transfer becomes an explicit failure (`FAILED` / `RESTORED_WITHOUT_DATA`) instead of a
/// queue entry that can never be delivered. Returns how many were failed.
pub async fn fail_restored_transfers() -> ApiResult<u64> {
    let ids = db::query!(
        "SELECT id FROM transfers WHERE state NOT IN ('DELIVERED','EXPIRED','CANCELLED','REJECTED','FAILED')"
    )
    .select_as::<String>()
    .await?;
    let mut failed = 0;
    for id in ids {
        tx(async |_| {
            let Some(t): Option<Transfer> = load(&id).await? else {
                return Ok(());
            };
            if !t.state().is_terminal() {
                super::transition(&t, S::Failed, t.route(), Some("RESTORED_WITHOUT_DATA"), None).await?;
                failed += 1;
            }
            Ok(())
        })
        .await?;
    }
    Ok(failed)
}
