use laravel::db::{self, Transaction};

/// ADR 0003 ek, read receipts: organisation policy and per-user preference (both default on),
/// and one row per (message, reading user) with the edge's own time. No content.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "ALTER TABLE settings ADD COLUMN read_receipts_enabled INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE users ADD COLUMN read_receipts INTEGER NOT NULL DEFAULT 1;
        CREATE TABLE message_reads (
            message_id TEXT NOT NULL REFERENCES messages(id),
            user_id TEXT NOT NULL REFERENCES users(id),
            device_id TEXT NOT NULL REFERENCES devices(id),
            read_at INTEGER NOT NULL,
            PRIMARY KEY (message_id, user_id)
        );
        CREATE INDEX message_reads_user ON message_reads (user_id);"
    )
    .unprepared()
    .await?;
    Ok(())
}
