use laravel::db::{self, Transaction};

/// `GET /transfers` filters by user: one index per side. Disposal records are written in the
/// transaction that deletes the content; the physical evidence (WAL checkpoint) exists only after
/// that commit, so a record whose `physical_method` is still NULL may be completed once. Every
/// other update stays refused.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE INDEX transfers_sender_user ON transfers (sender_user_id, created_at);
        CREATE INDEX transfers_recipient_user ON transfers (recipient_user_id, created_at);
        CREATE INDEX disposal_records_physical_pending ON disposal_records (id) WHERE physical_method IS NULL;
        DROP TRIGGER disposal_records_no_update;
        CREATE TRIGGER disposal_records_no_update BEFORE UPDATE ON disposal_records
            WHEN NOT (OLD.physical_method IS NULL AND NEW.physical_method IS NOT NULL
                AND NEW.id IS OLD.id AND NEW.subject_kind IS OLD.subject_kind
                AND NEW.transfer_id IS OLD.transfer_id AND NEW.message_id IS OLD.message_id
                AND NEW.method IS OLD.method AND NEW.objects IS OLD.objects AND NEW.bytes IS OLD.bytes
                AND NEW.verified IS OLD.verified AND NEW.result IS OLD.result AND NEW.created_at IS OLD.created_at)
            BEGIN SELECT RAISE(ABORT, 'disposal records are append-only'); END;"
    )
    .unprepared()
    .await?;
    Ok(())
}
