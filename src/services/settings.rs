//! Versioned node policy (TTL, quotas, network allow-list).

use guide_contracts::{
    DIRECTORY_SCOPES, MAX_MESSAGE_TTL_SECS, MAX_RETENTION_DAYS, MAX_TTL_SECS, MIN_AUDIT_RETENTION_DAYS,
    MIN_DISPOSAL_RETENTION_DAYS, MIN_MESSAGE_TTL_SECS, MIN_RECEIPT_RETENTION_DAYS, MIN_TTL_SECS, P2pPolicy,
};
pub use guide_contracts::{SettingsPatch, SettingsView};
use laravel::db;

use super::audit::{self, Event};
use super::support::{ApiErr, ApiResult, fail, iso, now_ms, tx};

#[derive(Debug, Clone, db::FromRow)]
pub struct Settings {
    pub version: i64,
    pub ttl_secs: i64,
    pub user_quota_bytes: i64,
    pub node_quota_bytes: i64,
    pub allowed_cidrs: String,
    pub message_ttl_secs: i64,
    pub p2p_cidrs: String,
    pub p2p_allow_mdns: bool,
    pub audit_retention_days: i64,
    pub disposal_retention_days: i64,
    pub receipt_retention_days: i64,
    pub directory_scope: String,
    pub read_receipts_enabled: bool,
    pub updated_by: Option<String>,
    pub updated_at: i64,
}

impl Settings {
    pub fn allowed_cidrs(&self) -> Vec<ipnet::IpNet> {
        self.cidr_list().iter().filter_map(|s| s.parse().ok()).collect()
    }
    pub fn cidr_list(&self) -> Vec<String> {
        serde_json::from_str(&self.allowed_cidrs).unwrap_or_default()
    }
    pub fn p2p_cidr_list(&self) -> Vec<String> {
        serde_json::from_str(&self.p2p_cidrs).unwrap_or_default()
    }

    /// Networks the edge itself admits: the policy list, or the ADR 0006 private default.
    pub fn base_cidrs(&self) -> Vec<ipnet::IpNet> {
        let policy = self.allowed_cidrs();
        if policy.is_empty() {
            super::auth::default_cidrs()
        } else {
            policy
        }
    }

    /// ADR 0009: the P2P list is the base list, or the administrator's narrowing of it. An
    /// entry no longer inside the base list (after an allow-list change) is dropped, never kept.
    pub fn p2p_policy(&self) -> P2pPolicy {
        let base = self.base_cidrs();
        let narrowed: Vec<ipnet::IpNet> = self.p2p_cidr_list().iter().filter_map(|c| c.parse().ok()).collect();
        let list = if self.p2p_cidr_list().is_empty() {
            base
        } else {
            narrowed.into_iter().filter(|net| within(net, &base)).collect()
        };
        P2pPolicy {
            allowed_cidrs: list.iter().map(ToString::to_string).collect(),
            allow_mdns: self.p2p_allow_mdns,
            version: self.version,
        }
    }

    pub fn view(&self) -> SettingsView {
        SettingsView {
            version: self.version,
            ttl_secs: self.ttl_secs,
            user_quota_bytes: self.user_quota_bytes,
            node_quota_bytes: self.node_quota_bytes,
            allowed_cidrs: self.cidr_list(),
            message_ttl_secs: self.message_ttl_secs,
            p2p_cidrs: self.p2p_cidr_list(),
            p2p_allow_mdns: self.p2p_allow_mdns,
            audit_retention_days: self.audit_retention_days,
            disposal_retention_days: self.disposal_retention_days,
            receipt_retention_days: self.receipt_retention_days,
            directory_scope: self.directory_scope.clone(),
            read_receipts_enabled: self.read_receipts_enabled,
            updated_by: self.updated_by.clone(),
            updated_at: iso(self.updated_at),
        }
    }
}

pub async fn current() -> laravel::Result<Settings> {
    db::query!("SELECT version, ttl_secs, user_quota_bytes, node_quota_bytes, allowed_cidrs, message_ttl_secs,
        p2p_cidrs, p2p_allow_mdns, audit_retention_days, disposal_retention_days, receipt_retention_days, directory_scope,
        read_receipts_enabled, updated_by, updated_at FROM settings WHERE id = 1")
        .select_one_as::<Settings>()
        .await?
        .ok_or_else(|| laravel::Error::from(std::io::Error::other("settings row missing; run migrate")))
}

/// Local recovery (console only, F-05): reset the policy allow-list so the private default of
/// ADR 0006 applies again, or set the given networks. Never reachable over HTTP.
pub async fn recover_network(cidrs: Vec<String>) -> ApiResult<SettingsView> {
    if cidrs.iter().any(|c| c.parse::<ipnet::IpNet>().is_err()) {
        return Err(ApiErr::bad_request("invalid_cidr"));
    }
    let text = serde_json::to_string(&cidrs).unwrap();
    let view = tx(async |_| {
        let old = current().await?;
        let (version, now) = (old.version + 1, now_ms());
        db::query!(
            "UPDATE settings SET version = {version}, allowed_cidrs = {text}, updated_by = 'console', updated_at = {now} WHERE id = 1"
        )
        .update()
        .await?;
        audit::append(Event::new("admin.network.recover").actor("console").reason("allowed_cidrs")).await?;
        Ok(current().await?.view())
    })
    .await?;
    crate::signaling::hub().broadcast_policy(view.version);
    Ok(view)
}

/// Conditional update: the caller's version must match. Existing transfers keep their TTL.
pub async fn update(actor: &str, patch: SettingsPatch) -> ApiResult<SettingsView> {
    if let Some(ttl) = patch.ttl_secs
        && !(MIN_TTL_SECS as i64..=MAX_TTL_SECS as i64).contains(&ttl)
    {
        return Err(ApiErr::bad_request("invalid_ttl").field("ttlSecs", "300..604800"));
    }
    if let Some(ttl) = patch.message_ttl_secs
        && !(MIN_MESSAGE_TTL_SECS as i64..=MAX_MESSAGE_TTL_SECS as i64).contains(&ttl)
    {
        return Err(ApiErr::bad_request("invalid_message_ttl").field("messageTtlSecs", "86400..31536000"));
    }
    if patch.user_quota_bytes.is_some_and(|q| q < 0) || patch.node_quota_bytes.is_some_and(|q| q < 0) {
        return Err(ApiErr::bad_request("invalid_quota"));
    }
    if let Some(list) = &patch.allowed_cidrs
        && list.iter().any(|c| c.parse::<ipnet::IpNet>().is_err())
    {
        return Err(ApiErr::bad_request("invalid_cidr").field("allowedCidrs", "CIDR"));
    }
    for (value, min, code, field) in [
        (
            patch.audit_retention_days,
            MIN_AUDIT_RETENTION_DAYS,
            "invalid_audit_retention",
            "auditRetentionDays",
        ),
        (
            patch.disposal_retention_days,
            MIN_DISPOSAL_RETENTION_DAYS,
            "invalid_disposal_retention",
            "disposalRetentionDays",
        ),
        (
            patch.receipt_retention_days,
            MIN_RECEIPT_RETENTION_DAYS,
            "invalid_receipt_retention",
            "receiptRetentionDays",
        ),
    ] {
        if value.is_some_and(|days| !(min..=MAX_RETENTION_DAYS).contains(&days)) {
            return Err(ApiErr::bad_request(code).field(field, &format!("{min}..{MAX_RETENTION_DAYS}")));
        }
    }
    if patch
        .directory_scope
        .as_deref()
        .is_some_and(|scope| !DIRECTORY_SCOPES.contains(&scope))
    {
        return Err(ApiErr::bad_request("invalid_directory_scope").field("directoryScope", "all|same_group"));
    }
    let p2p_nets: Option<Vec<ipnet::IpNet>> = match &patch.p2p_cidrs {
        Some(list) => Some(
            list.iter()
                .map(|c| c.parse())
                .collect::<Result<_, _>>()
                .map_err(|_| ApiErr::bad_request("invalid_cidr").field("p2pCidrs", "CIDR"))?,
        ),
        None => None,
    };
    let view = tx(async |_| {
        let old = current().await?;
        if old.version != patch.expected_version {
            return fail(ApiErr::conflict("version_conflict"));
        }
        let ttl = patch.ttl_secs.unwrap_or(old.ttl_secs);
        let user_quota = patch.user_quota_bytes.unwrap_or(old.user_quota_bytes);
        let node_quota = patch.node_quota_bytes.unwrap_or(old.node_quota_bytes);
        let cidrs = patch.allowed_cidrs.clone().map(|l| serde_json::to_string(&l).unwrap()).unwrap_or(old.allowed_cidrs.clone());
        let message_ttl = patch.message_ttl_secs.unwrap_or(old.message_ttl_secs);
        let next = Settings { allowed_cidrs: cidrs.clone(), ..old.clone() };
        if let Some(nets) = &p2p_nets
            && !nets.iter().all(|net| within(net, &next.base_cidrs()))
        {
            return fail(ApiErr::bad_request("p2p_cidr_outside_allowed").field("p2pCidrs", "allowedCidrs alt kümesi"));
        }
        let p2p = patch.p2p_cidrs.clone().map(|l| serde_json::to_string(&l).unwrap()).unwrap_or(old.p2p_cidrs.clone());
        let mdns = patch.p2p_allow_mdns.unwrap_or(old.p2p_allow_mdns);
        let audit_days = patch.audit_retention_days.unwrap_or(old.audit_retention_days);
        let disposal_days = patch.disposal_retention_days.unwrap_or(old.disposal_retention_days);
        let receipt_days = patch.receipt_retention_days.unwrap_or(old.receipt_retention_days);
        let scope = patch.directory_scope.clone().unwrap_or(old.directory_scope.clone());
        let read_receipts = patch.read_receipts_enabled.unwrap_or(old.read_receipts_enabled);
        let changed_fields = [
            ("ttlSecs", ttl != old.ttl_secs),
            ("userQuotaBytes", user_quota != old.user_quota_bytes),
            ("nodeQuotaBytes", node_quota != old.node_quota_bytes),
            ("allowedCidrs", cidrs != old.allowed_cidrs),
            ("messageTtlSecs", message_ttl != old.message_ttl_secs),
            ("p2pCidrs", p2p != old.p2p_cidrs),
            ("p2pAllowMdns", mdns != old.p2p_allow_mdns),
            ("auditRetentionDays", audit_days != old.audit_retention_days),
            ("disposalRetentionDays", disposal_days != old.disposal_retention_days),
            ("receiptRetentionDays", receipt_days != old.receipt_retention_days),
            ("directoryScope", scope != old.directory_scope),
            ("readReceiptsEnabled", read_receipts != old.read_receipts_enabled),
        ]
        .iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(",");
        let (version, now) = (old.version + 1, now_ms());
        let changed = db::query!(
            "UPDATE settings SET version = {version}, ttl_secs = {ttl}, user_quota_bytes = {user_quota},
             node_quota_bytes = {node_quota}, allowed_cidrs = {cidrs}, message_ttl_secs = {message_ttl},
             p2p_cidrs = {p2p}, p2p_allow_mdns = {mdns}, audit_retention_days = {audit_days},
             disposal_retention_days = {disposal_days}, receipt_retention_days = {receipt_days}, directory_scope = {scope},
             read_receipts_enabled = {read_receipts}, updated_by = {actor}, updated_at = {now}
             WHERE id = 1 AND version = {old.version}"
        )
        .update()
        .await?;
        if changed != 1 {
            return fail(ApiErr::conflict("version_conflict"));
        }
        if old.read_receipts_enabled && !read_receipts {
            // Turning the policy off also drops the read state already held (data minimisation).
            let removed = db::query!("DELETE FROM message_reads").delete().await?;
            if removed > 0 {
                let reason = format!("message_reads:{removed}");
                audit::append(Event::new("retention.purge").actor("system").reason(reason.as_str())).await?;
            }
        }
        audit::append(Event::new("admin.settings.update").actor(actor).reason(changed_fields.as_str())).await?;
        Ok(current().await?.view())
    })
    .await?;
    crate::signaling::hub().broadcast_policy(view.version);
    Ok(view)
}

fn within(net: &ipnet::IpNet, base: &[ipnet::IpNet]) -> bool {
    base.iter().any(|b| b.contains(net))
}
