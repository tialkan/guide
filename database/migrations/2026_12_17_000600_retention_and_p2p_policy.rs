use laravel::db::{self, Transaction};

/// F-06, F-14, F-27: retention periods (days), the recipient scope and the P2P policy carried to
/// clients. Signed audit periods (F-06/F-07): rows of the hash chain may be deleted only when an
/// append-only, signed period record covers them (the archive was written first); disposal
/// records and receipts only under a retention permit set by the worker inside its transaction.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "ALTER TABLE settings ADD COLUMN p2p_cidrs TEXT NOT NULL DEFAULT '[]';
        ALTER TABLE settings ADD COLUMN p2p_allow_mdns INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE settings ADD COLUMN audit_retention_days INTEGER NOT NULL DEFAULT 1095;
        ALTER TABLE settings ADD COLUMN disposal_retention_days INTEGER NOT NULL DEFAULT 1095;
        ALTER TABLE settings ADD COLUMN receipt_retention_days INTEGER NOT NULL DEFAULT 1095;
        ALTER TABLE settings ADD COLUMN directory_scope TEXT NOT NULL DEFAULT 'all';
        ALTER TABLE users ADD COLUMN directory_group TEXT;
        CREATE TABLE audit_periods (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            first_seq INTEGER NOT NULL,
            last_seq INTEGER NOT NULL,
            last_hash TEXT NOT NULL,
            archive_sha256 TEXT NOT NULL,
            signature TEXT NOT NULL,
            key_id TEXT NOT NULL,
            closed_at INTEGER NOT NULL
        );
        CREATE TRIGGER audit_periods_no_update BEFORE UPDATE ON audit_periods
            BEGIN SELECT RAISE(ABORT, 'audit periods are append-only'); END;
        CREATE TRIGGER audit_periods_no_delete BEFORE DELETE ON audit_periods
            BEGIN SELECT RAISE(ABORT, 'audit periods are append-only'); END;
        DROP TRIGGER audit_events_no_delete;
        CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
            WHEN NOT EXISTS (SELECT 1 FROM audit_periods WHERE OLD.seq <= last_seq)
            BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
        CREATE TABLE retention_permits (
            kind TEXT PRIMARY KEY CHECK (kind IN ('disposal','receipt')),
            cutoff INTEGER NOT NULL
        );
        DROP TRIGGER disposal_records_no_delete;
        CREATE TRIGGER disposal_records_no_delete BEFORE DELETE ON disposal_records
            WHEN NOT EXISTS (SELECT 1 FROM retention_permits WHERE kind = 'disposal' AND OLD.created_at < cutoff)
            BEGIN SELECT RAISE(ABORT, 'disposal records are append-only'); END;
        DROP TRIGGER receipts_no_delete;
        CREATE TRIGGER receipts_no_delete BEFORE DELETE ON receipts
            WHEN NOT EXISTS (SELECT 1 FROM retention_permits WHERE kind = 'receipt' AND OLD.received_at < cutoff)
            BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;"
    )
    .unprepared()
    .await?;
    Ok(())
}
