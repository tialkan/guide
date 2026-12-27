use laravel::db::{self, Transaction};

/// `users.disabled_by`: 'ldap' while the directory, not an administrator, keeps the account closed;
/// such an account opens again when the person returns. Accounts closed before this migration stay
/// NULL and closed: who closed them is not known.
/// `users.admin_cert_not_after`: end of the browser certificate (Unix ms), for the expiry warning.
/// `device_certificates.issuer_fingerprint`: the issuing CA, whose CRL lists only its own serials.
/// NULL: issued before this migration.
/// `certificate_renewals.chain_pem`: the chain that signed the certificate, for an answer repeated after
/// the issuing CA changed. NULL: issued before this migration.
/// `login_failures.refused`: attempts refused during the running lock; one audit event carries the
/// number instead of one event per attempt.
pub async fn migrate(_tx: &mut Transaction<'_>) -> laravel::Result<()> {
    db::query!(
        "ALTER TABLE users ADD COLUMN disabled_by TEXT CHECK (disabled_by IN ('ldap'));
        ALTER TABLE users ADD COLUMN admin_cert_not_after INTEGER;
        ALTER TABLE device_certificates ADD COLUMN issuer_fingerprint TEXT;
        ALTER TABLE certificate_renewals ADD COLUMN chain_pem TEXT;
        ALTER TABLE login_failures ADD COLUMN refused INTEGER NOT NULL DEFAULT 0;"
    )
    .unprepared()
    .await?;
    Ok(())
}
