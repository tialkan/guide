use laravel::db::{self, Transaction};

pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE TABLE devices (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            name TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('PENDING','ACTIVE','REVOKED')),
            cert_fingerprint TEXT NOT NULL UNIQUE,
            current_key_version INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            approved_at INTEGER,
            approved_by TEXT,
            revoked_at INTEGER
        );
        CREATE INDEX devices_user_index ON devices (user_id, status);
        CREATE TABLE device_keys (
            device_id TEXT NOT NULL REFERENCES devices(id),
            version INTEGER NOT NULL,
            sign_public_key TEXT NOT NULL,
            wrap_public_key TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            approved_at INTEGER,
            revoked_at INTEGER,
            PRIMARY KEY (device_id, version)
        );
        CREATE TABLE enrollments (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            code_hash TEXT NOT NULL UNIQUE,
            expires_at INTEGER NOT NULL,
            used_at INTEGER,
            device_id TEXT,
            created_by TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE challenges (
            id TEXT PRIMARY KEY,
            challenge TEXT NOT NULL,
            cert_fingerprint TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used_at INTEGER,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX challenges_cert_index ON challenges (cert_fingerprint, created_at);
        CREATE TABLE auth_sessions (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            device_id TEXT REFERENCES devices(id),
            cert_fingerprint TEXT NOT NULL,
            refresh_hash TEXT NOT NULL UNIQUE,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            rotated_at INTEGER,
            revoked_at INTEGER,
            revoke_reason TEXT
        );
        CREATE INDEX auth_sessions_user_index ON auth_sessions (user_id, revoked_at);
        CREATE TABLE refresh_tokens (
            token_hash TEXT PRIMARY KEY,
            session_id TEXT NOT NULL REFERENCES auth_sessions(id),
            created_at INTEGER NOT NULL,
            used_at INTEGER
        );
        CREATE TABLE service_keys (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            scope TEXT NOT NULL CHECK (scope IN ('metrics:read')),
            cert_fingerprint TEXT,
            created_by TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER
        );
        CREATE TABLE settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            version INTEGER NOT NULL,
            ttl_secs INTEGER NOT NULL,
            user_quota_bytes INTEGER NOT NULL,
            node_quota_bytes INTEGER NOT NULL,
            allowed_cidrs TEXT NOT NULL,
            updated_by TEXT,
            updated_at INTEGER NOT NULL
        );
        INSERT INTO settings (id, version, ttl_secs, user_quota_bytes, node_quota_bytes, allowed_cidrs, updated_at)
            VALUES (1, 1, 86400, 5000000000, 50000000000, '[]', 0);
        CREATE TABLE transfers (
            id TEXT PRIMARY KEY,
            sender_user_id TEXT NOT NULL REFERENCES users(id),
            sender_device_id TEXT NOT NULL REFERENCES devices(id),
            sender_key_version INTEGER NOT NULL,
            recipient_user_id TEXT NOT NULL REFERENCES users(id),
            recipient_device_id TEXT NOT NULL REFERENCES devices(id),
            recipient_key_version INTEGER NOT NULL,
            size_bytes INTEGER NOT NULL,
            chunk_count INTEGER NOT NULL,
            state TEXT NOT NULL,
            route TEXT NOT NULL,
            version INTEGER NOT NULL,
            reason TEXT,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            terminal_at INTEGER,
            cleanup_state TEXT NOT NULL DEFAULT 'NONE'
        );
        CREATE INDEX transfers_recipient_state_expiry ON transfers (recipient_device_id, state, expires_at);
        CREATE INDEX transfers_state_expiry ON transfers (state, expires_at);
        CREATE INDEX transfers_sender ON transfers (sender_device_id, state);
        CREATE TABLE envelopes (
            transfer_id TEXT PRIMARY KEY REFERENCES transfers(id),
            envelope_hash TEXT NOT NULL,
            body TEXT,
            created_at INTEGER NOT NULL,
            purged_at INTEGER
        );
        CREATE TABLE chunks (
            transfer_id TEXT NOT NULL REFERENCES transfers(id),
            idx INTEGER NOT NULL,
            cipher_len INTEGER NOT NULL,
            cipher_hash TEXT NOT NULL,
            object_key TEXT NOT NULL UNIQUE,
            verified INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            UNIQUE (transfer_id, idx)
        );
        CREATE TABLE reservations (
            transfer_id TEXT PRIMARY KEY REFERENCES transfers(id),
            user_id TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            released_at INTEGER
        );
        CREATE TABLE leases (
            id TEXT PRIMARY KEY,
            transfer_id TEXT NOT NULL REFERENCES transfers(id),
            kind TEXT NOT NULL CHECK (kind IN ('direct','download')),
            device_id TEXT NOT NULL,
            transfer_version INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            active INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX leases_one_active ON leases (transfer_id, device_id) WHERE active = 1;
        CREATE TABLE receipts (
            transfer_id TEXT PRIMARY KEY REFERENCES transfers(id),
            envelope_hash TEXT NOT NULL,
            recipient_device_id TEXT NOT NULL,
            key_version INTEGER NOT NULL,
            receipt TEXT NOT NULL,
            received_at INTEGER NOT NULL
        );
        CREATE TABLE idempotency (
            actor TEXT NOT NULL,
            operation TEXT NOT NULL,
            idem_key TEXT NOT NULL,
            request_hash TEXT NOT NULL,
            status INTEGER NOT NULL,
            response TEXT NOT NULL,
            transfer_id TEXT,
            created_at INTEGER NOT NULL,
            UNIQUE (actor, operation, idem_key)
        );
        CREATE TABLE outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL CHECK (kind IN ('cleanup','notify')),
            transfer_id TEXT,
            payload TEXT,
            state TEXT NOT NULL CHECK (state IN ('PENDING','RUNNING','DONE','RETRY')),
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            done_at INTEGER
        );
        CREATE INDEX outbox_state ON outbox (state, kind);
        CREATE TABLE audit_events (
            seq INTEGER PRIMARY KEY,
            at INTEGER NOT NULL,
            type TEXT NOT NULL,
            transfer_ref TEXT,
            actor_ref TEXT,
            event TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        );
        CREATE INDEX audit_events_type ON audit_events (type, at);
        CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
        CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
        CREATE TABLE checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            seq INTEGER NOT NULL,
            head_hash TEXT NOT NULL,
            signature TEXT NOT NULL,
            key_id TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE disposal_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transfer_id TEXT NOT NULL,
            method TEXT NOT NULL,
            objects INTEGER NOT NULL,
            bytes INTEGER NOT NULL,
            verified INTEGER NOT NULL,
            result TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );"
    )
    .unprepared()
    .await?;
    Ok(())
}
