use laravel::db::{self, Transaction};

/// ADR 0005: CSR enrollments, certificates issued by the edge's issuing CA (for the CRL), LDAP
/// account mapping and LDAP sync state.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE TABLE csr_enrollments (
            id TEXT PRIMARY KEY,
            device_id TEXT NOT NULL UNIQUE REFERENCES devices(id),
            csr_pem TEXT NOT NULL,
            csr_fingerprint TEXT NOT NULL,
            poll_secret_hash TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN ('PENDING','APPROVED','REJECTED')),
            certificate_pem TEXT,
            chain_pem TEXT,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        );
        CREATE TABLE device_certificates (
            fingerprint TEXT PRIMARY KEY,
            device_id TEXT NOT NULL REFERENCES devices(id),
            serial_hex TEXT NOT NULL UNIQUE,
            not_after INTEGER NOT NULL,
            issued_at INTEGER NOT NULL,
            revoked_at INTEGER
        );
        CREATE INDEX device_certificates_device ON device_certificates (device_id);
        ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local','ldap'));
        ALTER TABLE users ADD COLUMN ldap_dn TEXT;
        ALTER TABLE users ADD COLUMN ldap_guid TEXT;
        CREATE UNIQUE INDEX users_ldap_guid ON users (ldap_guid) WHERE ldap_guid IS NOT NULL;
        CREATE TABLE ldap_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last_sync_at INTEGER,
            last_error_code TEXT
        );
        INSERT INTO ldap_state (id) VALUES (1);"
    )
    .unprepared()
    .await?;
    Ok(())
}
