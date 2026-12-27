use laravel::db::{self, Transaction};

/// Indexes for the queries the cleanup worker and every request repeat on tables that only grow;
/// `purge_counts` holds the day's total of short-lived rows deleted, until the worker writes it to
/// the audit chain (class and count, no person). Disposal records are kept 1096 days: 1095 is one
/// day short of three years that contain a 29 February.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE INDEX leases_transfer ON leases (transfer_id, kind, expires_at);
        CREATE INDEX leases_active_expiry ON leases (expires_at) WHERE active = 1;
        CREATE INDEX idempotency_transfer ON idempotency (transfer_id);
        CREATE INDEX outbox_transfer ON outbox (transfer_id, kind, state);
        CREATE INDEX reservations_open ON reservations (user_id, bytes) WHERE released_at IS NULL;
        CREATE INDEX messages_expiry ON messages (expires_at);
        CREATE INDEX messages_sender_pending ON messages (sender_user_id, size_bytes) WHERE body IS NOT NULL;
        CREATE INDEX refresh_tokens_session ON refresh_tokens (session_id);
        CREATE INDEX disposal_records_created ON disposal_records (created_at);
        CREATE INDEX receipts_received ON receipts (received_at);
        CREATE TABLE purge_counts (
            class TEXT PRIMARY KEY,
            day INTEGER NOT NULL,
            count INTEGER NOT NULL
        );
        UPDATE settings SET disposal_retention_days = 1096 WHERE disposal_retention_days < 1096;"
    )
    .unprepared()
    .await?;
    Ok(())
}
