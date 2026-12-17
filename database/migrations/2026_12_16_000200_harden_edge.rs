use laravel::db::{self, Transaction};

/// Edge hardening (findings F-02, F-04, F-07, F-11, ADR 0003 settings): per-source login
/// throttling, the first-DIRECT marker, disposal records that keep logical deletion and physical
/// evidence apart, the message TTL setting and append-only evidence tables.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE TABLE login_failures (
            username TEXT NOT NULL,
            source_hash TEXT NOT NULL,
            failures INTEGER NOT NULL,
            locked_until INTEGER,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (username, source_hash)
        );
        ALTER TABLE transfers ADD COLUMN direct_at INTEGER;
        ALTER TABLE settings ADD COLUMN message_ttl_secs INTEGER NOT NULL DEFAULT 2592000;
        CREATE TABLE disposal_records_new (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject_kind TEXT NOT NULL DEFAULT 'transfer' CHECK (subject_kind IN ('transfer','message')),
            transfer_id TEXT,
            message_id TEXT,
            method TEXT NOT NULL,
            objects INTEGER NOT NULL,
            bytes INTEGER NOT NULL,
            verified INTEGER NOT NULL,
            result TEXT NOT NULL,
            physical_method TEXT,
            physical_verified INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            CHECK ((transfer_id IS NULL) != (message_id IS NULL))
        );
        INSERT INTO disposal_records_new (id, subject_kind, transfer_id, method, objects, bytes, verified, result, physical_method, physical_verified, created_at)
            SELECT id, 'transfer', transfer_id, method, objects, bytes, verified, result, 'not recorded (before F-02)', 0, created_at FROM disposal_records;
        DROP TABLE disposal_records;
        ALTER TABLE disposal_records_new RENAME TO disposal_records;
        CREATE INDEX disposal_records_transfer ON disposal_records (transfer_id);
        CREATE TRIGGER checkpoints_no_update BEFORE UPDATE ON checkpoints
            BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
        CREATE TRIGGER checkpoints_no_delete BEFORE DELETE ON checkpoints
            BEGIN SELECT RAISE(ABORT, 'checkpoints are append-only'); END;
        CREATE TRIGGER disposal_records_no_update BEFORE UPDATE ON disposal_records
            BEGIN SELECT RAISE(ABORT, 'disposal records are append-only'); END;
        CREATE TRIGGER disposal_records_no_delete BEFORE DELETE ON disposal_records
            BEGIN SELECT RAISE(ABORT, 'disposal records are append-only'); END;
        CREATE TRIGGER receipts_no_update BEFORE UPDATE ON receipts
            BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
        CREATE TRIGGER receipts_no_delete BEFORE DELETE ON receipts
            BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;"
    )
    .unprepared()
    .await?;
    Ok(())
}
