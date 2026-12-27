use std::path::PathBuf;

use laravel::config::Section;
use laravel::config::app::Environment;

/// Every environment except `local` and `testing` runs with the production checks: `Production`,
/// `prod` or `staging` is a misspelling or a copy of production, never a reason to drop them.
pub fn is_strict() -> bool {
    !matches!(laravel::config().app.env, Environment::Local | Environment::Testing)
}

/// GUIDE edge settings read from the environment.
#[derive(Debug, Clone, Section)]
pub struct Guide {
    /// Data directory for keys, the encrypted queue and temporary files.
    #[env("GUIDE_DATA_DIR")]
    pub data_dir: Option<String>,
    /// TLS listen address.
    #[env("GUIDE_LISTEN")]
    pub listen: Option<String>,
    #[env("GUIDE_TLS_CERT")]
    pub tls_cert: Option<String>,
    #[env("GUIDE_TLS_KEY")]
    pub tls_key: Option<String>,
    /// CA bundle that device certificates must chain to.
    #[env("GUIDE_TLS_CA")]
    pub tls_ca: Option<String>,
    /// Comma separated CIDRs allowed to reach the API (empty = any).
    #[env("GUIDE_ALLOWED_CIDRS")]
    pub allowed_cidrs: Option<String>,
    /// Simultaneous HTTPS connections, 64..=20000 (default 512). One eighth is the most that
    /// clients without a certificate may hold; an open WebSocket does not count.
    #[env("GUIDE_MAX_CONNECTIONS")]
    pub max_connections: Option<u64>,
    /// Connections one address may hold without a client certificate (default 32). Devices with
    /// a certificate are never limited by address, so an institution behind NAT is not cut off.
    #[env("GUIDE_MAX_ANONYMOUS_PER_IP")]
    pub max_anonymous_per_ip: Option<u64>,
    /// Node identifier written into audit events.
    #[env("GUIDE_NODE_ID")]
    pub node_id: Option<String>,
    /// Minimum free disk share (percent) kept when reserving queue space. Default 10.
    #[env("GUIDE_MIN_FREE_PERCENT")]
    pub min_free_percent: Option<u64>,
    /// Audit signing key file, kept outside the data directory under a separate owner (F-07).
    /// Unset: `<data_dir>/keys/audit.key` (`local` and `testing` only; `serve` refuses elsewhere).
    #[env("GUIDE_AUDIT_KEY")]
    pub audit_key: Option<String>,
    /// JWT issuer/audience.
    #[env("GUIDE_ISSUER")]
    pub issuer: Option<String>,
    /// ADR 0005: issuing CA chain (issuing CA, then root) and its key (0600, outside the data
    /// directory). Unset: `<data_dir>/keys/issuing-ca.{crt,key}` in `local` and `testing` only.
    #[env("GUIDE_ISSUING_CA_CERT")]
    pub issuing_ca_cert: Option<String>,
    #[env("GUIDE_ISSUING_CA_KEY")]
    pub issuing_ca_key: Option<String>,
    /// ADR 0005 LDAP: `ldaps://host:636` or `ldap://host:389` with GUIDE_LDAP_STARTTLS=true.
    #[env("GUIDE_LDAP_URL")]
    pub ldap_url: Option<String>,
    #[env("GUIDE_LDAP_STARTTLS")]
    pub ldap_starttls: Option<String>,
    /// PEM bundle of the directory's CA.
    #[env("GUIDE_LDAP_CA")]
    pub ldap_ca: Option<String>,
    #[env("GUIDE_LDAP_BIND_DN")]
    pub ldap_bind_dn: Option<String>,
    /// File (0600) holding the service account password.
    #[env("GUIDE_LDAP_BIND_PASSWORD_FILE")]
    pub ldap_bind_password_file: Option<String>,
    #[env("GUIDE_LDAP_USER_BASE")]
    pub ldap_user_base: Option<String>,
    /// Default `(&(objectClass=user)(sAMAccountName={username}))`.
    #[env("GUIDE_LDAP_USER_FILTER")]
    pub ldap_user_filter: Option<String>,
    #[env("GUIDE_LDAP_USER_GROUP_DN")]
    pub ldap_user_group_dn: Option<String>,
    #[env("GUIDE_LDAP_ADMIN_GROUP_DN")]
    pub ldap_admin_group_dn: Option<String>,
}

impl Guide {
    pub fn current() -> Guide {
        laravel::config().section::<Guide>().clone()
    }

    pub fn data_dir(&self) -> PathBuf {
        match &self.data_dir {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ if is_strict() => PathBuf::from("/var/lib/guide"),
            _ => PathBuf::from("storage/guide"),
        }
    }

    pub fn listen(&self) -> String {
        self.listen
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "127.0.0.1:8443".into())
    }

    pub fn tls_paths(&self) -> (PathBuf, PathBuf, PathBuf) {
        let pki = self.data_dir().join("pki");
        let pick = |v: &Option<String>, d: &str| {
            v.clone()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| pki.join(d))
        };
        (
            pick(&self.tls_cert, "server.crt"),
            pick(&self.tls_key, "server.key"),
            pick(&self.tls_ca, "ca.crt"),
        )
    }

    /// Parsed allow-list; an unparsable entry is an error (callers fail closed).
    pub fn cidrs(&self) -> Result<Vec<ipnet::IpNet>, String> {
        self.allowed_cidrs
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.parse()
                    .map_err(|_| format!("GUIDE_ALLOWED_CIDRS: invalid entry `{s}`"))
            })
            .collect()
    }

    pub fn max_connections(&self) -> usize {
        self.max_connections.unwrap_or(512).clamp(64, 20_000) as usize
    }

    pub fn max_anonymous_per_ip(&self) -> usize {
        self.max_anonymous_per_ip.unwrap_or(32).clamp(1, 20_000) as usize
    }

    pub fn min_free_percent(&self) -> u64 {
        let value = self.min_free_percent.unwrap_or(10).min(90);
        if is_strict() { value.max(10) } else { value }
    }

    pub fn node_id(&self) -> String {
        self.node_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "edge-1".into())
    }

    /// (chain, key) of the issuing CA, or None when not configured.
    pub fn issuing_ca_paths(&self) -> Option<(PathBuf, PathBuf)> {
        let set = |v: &Option<String>| v.clone().filter(|s| !s.is_empty()).map(PathBuf::from);
        match (set(&self.issuing_ca_cert), set(&self.issuing_ca_key)) {
            (Some(cert), Some(key)) => Some((cert, key)),
            (None, None) if !is_strict() => {
                let keys = self.data_dir().join("keys");
                Some((keys.join("issuing-ca.crt"), keys.join("issuing-ca.key")))
            }
            _ => None,
        }
    }

    pub fn issuer(&self) -> String {
        self.issuer
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "guide-edge".into())
    }
}
