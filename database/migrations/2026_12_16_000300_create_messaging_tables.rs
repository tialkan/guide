use laravel::db::{self, Transaction};

/// ADR 0003 messaging: conversations with versioned membership, sealed messages (ciphertext
/// JSON only, nulled on purge) and per-device delivery state.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE TABLE conversations (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL CHECK (kind IN ('DIRECT','GROUP')),
            title TEXT,
            direct_key TEXT UNIQUE,
            version INTEGER NOT NULL,
            created_by TEXT NOT NULL REFERENCES users(id),
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            last_message_at INTEGER,
            CHECK ((kind = 'DIRECT') = (direct_key IS NOT NULL))
        );
        CREATE TABLE conversation_members (
            conversation_id TEXT NOT NULL REFERENCES conversations(id),
            user_id TEXT NOT NULL REFERENCES users(id),
            role TEXT NOT NULL CHECK (role IN ('OWNER','MEMBER')),
            joined_at INTEGER NOT NULL,
            PRIMARY KEY (conversation_id, user_id)
        );
        CREATE INDEX conversation_members_user ON conversation_members (user_id);
        CREATE TABLE messages (
            id TEXT PRIMARY KEY,
            conversation_id TEXT NOT NULL REFERENCES conversations(id),
            sender_user_id TEXT NOT NULL REFERENCES users(id),
            sender_device_id TEXT NOT NULL REFERENCES devices(id),
            conversation_version INTEGER NOT NULL,
            message_hash TEXT NOT NULL,
            body TEXT CHECK (body IS NULL OR length(body) <= 262144),
            size_bytes INTEGER NOT NULL,
            received_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            purged_at INTEGER,
            purge_reason TEXT
        );
        CREATE INDEX messages_conversation ON messages (conversation_id, received_at, id);
        CREATE INDEX messages_open ON messages (purged_at, expires_at);
        CREATE TABLE message_deliveries (
            message_id TEXT NOT NULL REFERENCES messages(id),
            device_id TEXT NOT NULL REFERENCES devices(id),
            user_id TEXT NOT NULL REFERENCES users(id),
            key_version INTEGER NOT NULL,
            acked_at INTEGER,
            PRIMARY KEY (message_id, device_id)
        );
        CREATE INDEX message_deliveries_device ON message_deliveries (device_id, acked_at);"
    )
    .unprepared()
    .await?;
    Ok(())
}
