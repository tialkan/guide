use laravel::db::{self, Transaction};

// GUIDE identity replaces the scaffold's e-mail `users` table. `sessions` stays the framework's
// web session table (panel); API login sessions live in `auth_sessions`...
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "CREATE TABLE users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            roles TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('ACTIVE','LOCKED','DISABLED')),
            failed_logins INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER,
            admin_cert_fingerprint TEXT UNIQUE,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )"
    )
    .unprepared()
    .await?;

    tx.schema()
        .create("sessions", |table| {
            table.string("id").primary();
            table.big_integer("user_id").nullable().index();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.long_text("payload");
            table.timestamp("last_activity").index();
        })
        .await
}
