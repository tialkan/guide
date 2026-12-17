use laravel::config::database::{ConnectionConfig, Database};
use laravel::config::{self, Env};

// One writer connection: SQLite serializes writers anyway, and a single pooled connection keeps
// short GUIDE transactions from failing with SQLITE_BUSY on lock upgrade...
#[config::section]
fn database(env: &Env) -> Database {
    let mut database = Database::from_env(env);

    database
        .add_connection(
            "sqlite",
            ConnectionConfig::new(
                "sqlite://storage/app/database.sqlite?mode=rwc&journal_mode=wal&synchronous=full&busy_timeout=5000",
            )
            .max_connections(1)
            .initialize("PRAGMA foreign_keys = ON")
            // Freed pages and cells are zeroed, so purged envelope bodies and message ciphertext
            // do not linger in the file (F-02); the WAL is truncated after each disposal pass.
            .initialize("PRAGMA secure_delete = ON"),
        )
        .apply_env(env);

    database
}
