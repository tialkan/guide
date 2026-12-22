//! Hash-chained audit log (section 4.3). Events are appended inside the caller's transaction.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use laravel::db;
use serde_json::{Map, Value, json};

use super::support::{b64, iso, now_ms, secret_key};
use crate::config::guide::Guide;

#[derive(Debug, Default, Clone)]
pub struct Event<'a> {
    pub kind: &'a str,
    pub result: &'a str,
    pub actor: Option<&'a str>,
    pub device: Option<&'a str>,
    pub transfer: Option<&'a str>,
    pub reason: Option<&'a str>,
}

impl<'a> Event<'a> {
    pub fn new(kind: &'a str) -> Self {
        Self {
            kind,
            result: "ok",
            ..Default::default()
        }
    }
    pub fn result(mut self, result: &'a str) -> Self {
        self.result = result;
        self
    }
    pub fn actor(mut self, actor: impl Into<Option<&'a str>>) -> Self {
        self.actor = actor.into();
        self
    }
    pub fn device(mut self, device: impl Into<Option<&'a str>>) -> Self {
        self.device = device.into();
        self
    }
    pub fn transfer(mut self, transfer: &'a str) -> Self {
        self.transfer = Some(transfer);
        self
    }
    pub fn reason(mut self, reason: impl Into<Option<&'a str>>) -> Self {
        self.reason = reason.into();
        self
    }
}

#[derive(db::FromRow)]
struct Head {
    seq: i64,
    hash: String,
}

/// Append one event. Call inside the same transaction as the state change it records.
pub async fn append(event: Event<'_>) -> laravel::Result<i64> {
    let head = db::query!("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
        .select_one_as::<Head>()
        .await?;
    let (seq, prev) = match head {
        Some(head) => (head.seq + 1, decode_hash(&head.hash)?),
        None => (1, [0u8; 32]),
    };
    let at = now_ms();
    let body = event_body(seq, at, &event);
    let hash = guide_crypto::audit_next_hash(&prev, &body)?;
    let (prev_b64, hash_b64, text) = (b64(&prev), b64(&hash), body.to_string());
    let (kind, transfer, actor) = (event.kind, event.transfer, event.actor);
    db::query!(
        "INSERT INTO audit_events (seq, at, type, transfer_ref, actor_ref, event, prev_hash, hash)
         VALUES ({seq}, {at}, {kind}, {transfer}, {actor}, {text}, {prev_b64}, {hash_b64})"
    )
    .insert()
    .await?;
    Ok(seq)
}

fn event_body(seq: i64, at: i64, event: &Event<'_>) -> Value {
    let mut map = Map::new();
    map.insert("seq".into(), json!(seq));
    map.insert("at".into(), json!(iso(at)));
    map.insert("type".into(), json!(event.kind));
    map.insert("result".into(), json!(event.result));
    map.insert("nodeId".into(), json!(Guide::current().node_id()));
    for (name, value) in [
        ("actorRef", event.actor),
        ("deviceRef", event.device),
        ("transferRef", event.transfer),
        ("reasonCode", event.reason),
    ] {
        if let Some(value) = value {
            map.insert(name.into(), json!(value));
        }
    }
    Value::Object(map)
}

fn decode_hash(text: &str) -> laravel::Result<[u8; 32]> {
    let bytes = guide_crypto::unb64(text)?;
    bytes
        .try_into()
        .map_err(|_| laravel::Error::from(std::io::Error::other("bad audit hash length")))
}

fn audit_key() -> laravel::Result<SigningKey> {
    let configured = Guide::current().audit_key.filter(|p| !p.is_empty());
    let bytes = match configured {
        Some(path) => super::support::secret_key_at(std::path::PathBuf::from(path))?,
        None => secret_key("audit")?,
    };
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn audit_public_key() -> laravel::Result<String> {
    Ok(b64(audit_key()?.verifying_key().as_bytes()))
}

fn checkpoint_bytes(seq: i64, head: &str) -> laravel::Result<Vec<u8>> {
    Ok(guide_crypto::jcs(
        &json!({"kind": "guide.audit.checkpoint.v1", "seq": seq, "headHash": head}),
    )?)
}

/// Sign the current head with the separate audit key and store it in the DB and as a file
/// under `<data_dir>/checkpoints/` (meant to be copied off-node by the operator).
pub async fn checkpoint() -> laravel::Result<Option<i64>> {
    let Some(head) = db::query!("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
        .select_one_as::<Head>()
        .await?
    else {
        return Ok(None);
    };
    let key = audit_key()?;
    let signature = b64(&key.sign(&checkpoint_bytes(head.seq, &head.hash)?).to_bytes());
    let key_id = audit_public_key()?;
    let at = now_ms();
    db::query!(
        "INSERT INTO checkpoints (seq, head_hash, signature, key_id, created_at)
         VALUES ({head.seq}, {head.hash}, {signature}, {key_id}, {at})"
    )
    .insert()
    .await?;
    let file = super::support::data_dir()
        .join("checkpoints")
        .join(format!("{:012}.json", head.seq));
    let doc = json!({"seq": head.seq, "headHash": head.hash, "signature": signature, "keyId": key_id, "at": iso(at)});
    guide_pki::write_file(&file, doc.to_string().as_bytes(), 0o600)?;
    Ok(Some(head.seq))
}

#[derive(Debug, Default, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyReport {
    pub events: i64,
    pub head_hash: Option<String>,
    pub checkpoint_seq: Option<i64>,
    /// Last sequence number moved to a signed archive period (F-06), if any.
    pub archived_to: Option<i64>,
    pub problems: Vec<String>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

#[derive(db::FromRow)]
struct Row {
    seq: i64,
    event: String,
    prev_hash: String,
    hash: String,
}

#[derive(db::FromRow)]
struct Checkpoint {
    seq: i64,
    head_hash: String,
    signature: String,
    key_id: String,
}

/// Verify the whole chain: modification, sequence gaps and truncation behind the last checkpoint.
/// `external` may supply a checkpoint kept outside the DB (seq, headHash, signature, keyId).
pub async fn verify(external: Option<Value>) -> laravel::Result<VerifyReport> {
    verify_all(external.into_iter().collect()).await
}

/// The last full verification: when it finished (monotonic for its age, wall clock for display).
#[derive(Clone)]
pub struct Verified {
    finished: std::time::Instant,
    pub at: i64,
    pub report: VerifyReport,
}

const VERIFY_REUSE: std::time::Duration = std::time::Duration::from_secs(60);

static VERIFIED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, Verified>>> =
    std::sync::LazyLock::new(Default::default);

/// The result of a verification at most 60 s old, without running one.
pub fn verified_recently() -> Option<Verified> {
    VERIFIED
        .lock()
        .unwrap()
        .get(&super::support::data_dir())
        .filter(|v| v.finished.elapsed() < VERIFY_REUSE)
        .cloned()
}

/// F-16: the audit API and the panel show the chain state without re-hashing the whole log on
/// every page: one full `verify` serves both for 60 s, also while new events arrive.
pub async fn verify_cached() -> laravel::Result<Verified> {
    if let Some(verified) = verified_recently() {
        return Ok(verified);
    }
    let report = verify(None).await?;
    let verified = Verified {
        finished: std::time::Instant::now(),
        at: now_ms(),
        report,
    };
    VERIFIED
        .lock()
        .unwrap()
        .insert(super::support::data_dir(), verified.clone());
    Ok(verified)
}

/// As `verify`, against any number of externally kept checkpoints (`--checkpoint-dir`).
/// A chain whose oldest rows were archived (F-06) starts at a signed period record: its first
/// row must follow the period's last sequence number and link to the period's last hash.
pub async fn verify_all(external: Vec<Value>) -> laravel::Result<VerifyReport> {
    // Checkpoints, then events, then periods: whatever is written between these reads, a
    // checkpoint's event is in the log or in a period that is read after it.
    let checkpoints = db::query!("SELECT seq, head_hash, signature, key_id FROM checkpoints ORDER BY id")
        .select_as::<Checkpoint>()
        .await?;
    let rows = db::query!("SELECT seq, event, prev_hash, hash FROM audit_events ORDER BY seq")
        .select_as::<Row>()
        .await?;
    let periods = db::query!(
        "SELECT first_seq, last_seq, last_hash, archive_sha256, signature, key_id FROM audit_periods ORDER BY id"
    )
    .select_as::<Period>()
    .await?;
    let trusted = audit_public_key()?;
    // Hashing and signature checks grow with the log: not on an async thread.
    laravel::task::spawn_blocking(move || check_chain(rows, checkpoints, periods, external, &trusted))
        .await
        .map_err(|e| laravel::Error::from(std::io::Error::other(e.to_string())))?
}

fn check_chain(
    rows: Vec<Row>,
    mut checkpoints: Vec<Checkpoint>,
    periods: Vec<Period>,
    external: Vec<Value>,
    trusted: &str,
) -> laravel::Result<VerifyReport> {
    let mut report = VerifyReport {
        events: rows.len() as i64,
        ..Default::default()
    };
    let mut archived_to = 0;
    for period in &periods {
        if period.key_id != trusted || !period_signature_ok(period)? {
            report.problems.push(format!(
                "period {}..{}: signature invalid",
                period.first_seq, period.last_seq
            ));
        } else if period.first_seq != archived_to + 1 {
            report.problems.push(format!(
                "period {}..{}: does not follow the previous period",
                period.first_seq, period.last_seq
            ));
        } else {
            archived_to = period.last_seq;
        }
    }
    let mut prev = [0u8; 32];
    let mut expected_seq = 1;
    if archived_to > 0 {
        let anchor = periods
            .iter()
            .rev()
            .find(|p| p.last_seq == archived_to)
            .expect("anchor period");
        prev = decode_hash(&anchor.last_hash)?;
        expected_seq = archived_to + 1;
        report.archived_to = Some(archived_to);
    }
    // Rows the archive covers may still be present (deletion runs after the period is signed).
    let rows: Vec<Row> = rows.into_iter().filter(|row| row.seq > archived_to).collect();
    let mut hashes = std::collections::HashMap::new();
    for row in &rows {
        if row.seq != expected_seq {
            report
                .problems
                .push(format!("sequence gap: expected {expected_seq}, found {}", row.seq));
            expected_seq = row.seq;
        }
        if row.prev_hash != b64(&prev) {
            report
                .problems
                .push(format!("seq {}: previous hash does not match", row.seq));
        }
        let event: Value = serde_json::from_str(&row.event).unwrap_or(Value::Null);
        if event.get("seq").and_then(Value::as_i64) != Some(row.seq) {
            report
                .problems
                .push(format!("seq {}: event body sequence mismatch", row.seq));
        }
        let computed = guide_crypto::audit_next_hash(&prev, &event)?;
        if b64(&computed) != row.hash {
            report
                .problems
                .push(format!("seq {}: event modified (hash mismatch)", row.seq));
        }
        prev = decode_hash(&row.hash).unwrap_or(computed);
        hashes.insert(row.seq, row.hash.clone());
        expected_seq += 1;
    }
    report.head_hash = rows.last().map(|row| row.hash.clone());

    // Every stored checkpoint is checked, so deleting or rewriting older ones is noticed too.
    if checkpoints.windows(2).any(|w| w[1].seq < w[0].seq) {
        report.problems.push("checkpoints out of order".into());
    }
    for value in external {
        checkpoints.push(Checkpoint {
            seq: value["seq"].as_i64().unwrap_or(0),
            head_hash: value["headHash"].as_str().unwrap_or_default().into(),
            signature: value["signature"].as_str().unwrap_or_default().into(),
            key_id: value["keyId"].as_str().unwrap_or_default().into(),
        });
    }
    for checkpoint in &checkpoints {
        report.checkpoint_seq = Some(report.checkpoint_seq.unwrap_or(0).max(checkpoint.seq));
        if checkpoint.key_id != trusted || !signature_ok(checkpoint)? {
            report
                .problems
                .push(format!("checkpoint {}: signature invalid", checkpoint.seq));
            continue;
        }
        match hashes.get(&checkpoint.seq) {
            // Covered by a signed, archived period: its rows live in the archive file.
            None if checkpoint.seq <= archived_to => {}
            None => report.problems.push(format!(
                "truncated: checkpoint covers seq {} but log ends at {}",
                checkpoint.seq,
                rows.last().map_or(0, |row| row.seq)
            )),
            Some(hash) if *hash != checkpoint.head_hash => report
                .problems
                .push(format!("checkpoint {}: head hash differs", checkpoint.seq)),
            _ => {}
        }
    }
    Ok(report)
}

#[derive(db::FromRow)]
struct Period {
    first_seq: i64,
    last_seq: i64,
    last_hash: String,
    archive_sha256: String,
    signature: String,
    key_id: String,
}

fn period_bytes(first: i64, last: i64, last_hash: &str, archive: &str) -> laravel::Result<Vec<u8>> {
    Ok(guide_crypto::jcs(&json!({
        "kind": "guide.audit.period.v1", "firstSeq": first, "lastSeq": last, "lastHash": last_hash, "archiveSha256": archive,
    }))?)
}

fn period_signature_ok(period: &Period) -> laravel::Result<bool> {
    Ok(verify_with_key(
        &period.key_id,
        &period.signature,
        &period_bytes(
            period.first_seq,
            period.last_seq,
            &period.last_hash,
            &period.archive_sha256,
        )?,
    ))
}

fn verify_with_key(key_id: &str, signature: &str, bytes: &[u8]) -> bool {
    let Some(key) = guide_crypto::unb64(key_id)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
    else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key) else {
        return false;
    };
    let Ok(sig) = guide_crypto::unb64(signature) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&sig) else {
        return false;
    };
    key.verify(bytes, &sig).is_ok()
}

const MIN_PERIOD_MS: i64 = 86_400_000;

/// F-06: close the audit period of every event older than `cutoff_ms`. Order: a closing event
/// and a checkpoint are appended, the rows are written to a fsynced archive file under
/// `<data_dir>/audit-archive/`, the period is signed and stored, and only then are the rows
/// deleted (the delete trigger admits only rows a period covers). The newest row is never
/// archived, so new events keep linking to the chain.
pub async fn close_period(cutoff_ms: i64) -> laravel::Result<Option<(i64, i64)>> {
    let Some(oldest) = db::query!("SELECT seq FROM audit_events ORDER BY seq LIMIT 1")
        .scalar::<i64>()
        .await?
    else {
        return Ok(None);
    };
    // Close at most about one period per day: the oldest row must be a full day past the cutoff,
    // otherwise every worker pass would add a close event, a checkpoint and an archive file.
    let oldest_at = db::query!("SELECT at FROM audit_events WHERE seq = {oldest}")
        .scalar::<i64>()
        .await?
        .unwrap_or(i64::MAX);
    if oldest_at >= cutoff_ms - MIN_PERIOD_MS {
        return Ok(None);
    }
    let Some(last) = db::query!("SELECT MAX(seq) FROM audit_events WHERE at < {cutoff_ms}")
        .scalar::<Option<i64>>()
        .await?
        .flatten()
    else {
        return Ok(None);
    };
    let reason = format!("seq {oldest}..{last}");
    super::support::tx(async |_| {
        append(Event::new("audit.period.close").actor("system").reason(reason.as_str())).await?;
        Ok(())
    })
    .await
    .map_err(|e| laravel::Error::from(std::io::Error::other(e.code)))?;
    checkpoint().await?;
    let rows = db::query!(
        "SELECT seq, event, prev_hash, hash FROM audit_events WHERE seq BETWEEN {oldest} AND {last} ORDER BY seq"
    )
    .select_as::<Row>()
    .await?;
    let mut archive = String::new();
    for row in &rows {
        archive.push_str(
            &json!({"seq": row.seq, "event": row.event, "prevHash": row.prev_hash, "hash": row.hash}).to_string(),
        );
        archive.push('\n');
    }
    let last_hash = rows.last().map(|row| row.hash.clone()).unwrap_or_default();
    let digest = super::support::sha256_b64(archive.as_bytes());
    let file = super::support::data_dir()
        .join("audit-archive")
        .join(format!("period-{oldest:012}-{last:012}.jsonl"));
    guide_pki::write_file(&file, archive.as_bytes(), 0o600)?;
    let key = audit_key()?;
    let signature = b64(&key.sign(&period_bytes(oldest, last, &last_hash, &digest)?).to_bytes());
    let key_id = audit_public_key()?;
    let at = now_ms();
    let first = db::query!("SELECT COALESCE(MAX(last_seq), 0) + 1 FROM audit_periods")
        .scalar::<i64>()
        .await?
        .unwrap_or(1);
    db::query!(
        "INSERT INTO audit_periods (first_seq, last_seq, last_hash, archive_sha256, signature, key_id, closed_at)
         VALUES ({first}, {last}, {last_hash}, {digest}, {signature}, {key_id}, {at})"
    )
    .insert()
    .await?;
    db::query!("DELETE FROM audit_events WHERE seq <= {last}")
        .delete()
        .await?;
    Ok(Some((oldest, last)))
}

/// F-07: copy a fresh signed checkpoint to `dir` (an off-node mount). The directory must exist
/// (it is never created: an unmounted target must fail, not fill the root disk), every
/// checkpoint already there must verify against the chain, and the file is written atomically.
pub async fn export_checkpoint(dir: &std::path::Path) -> laravel::Result<i64> {
    if !dir.is_dir() {
        return Err(laravel::Error::from(std::io::Error::other(format!(
            "export dir {} missing (not mounted?)",
            dir.display()
        ))));
    }
    let existing = read_checkpoint_dir(dir)?;
    let seq = checkpoint()
        .await?
        .ok_or_else(|| laravel::Error::from(std::io::Error::other("no audit events")))?;
    let report = verify_all(
        existing
            .into_iter()
            .collect::<Result<_, _>>()
            .map_err(|e: String| laravel::Error::from(std::io::Error::other(e)))?,
    )
    .await?;
    if !report.ok() {
        return Err(laravel::Error::from(std::io::Error::other(format!(
            "export target does not continue the chain: {:?}",
            report.problems
        ))));
    }
    let source = super::support::data_dir()
        .join("checkpoints")
        .join(format!("{seq:012}.json"));
    guide_pki::write_file(&dir.join(format!("{seq:012}.json")), &std::fs::read(source)?, 0o600)?;
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    Ok(seq)
}

/// Every `*.json` in `dir`, parsed; an unreadable or malformed file is an error entry, never skipped.
pub fn read_checkpoint_dir(dir: &std::path::Path) -> laravel::Result<Vec<Result<Value, String>>> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    Ok(paths
        .into_iter()
        .map(|path| {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .filter(|v| v["seq"].is_i64() && v["signature"].is_string())
                .ok_or_else(|| format!("unreadable checkpoint file {}", path.display()))
        })
        .collect())
}

fn signature_ok(checkpoint: &Checkpoint) -> laravel::Result<bool> {
    let Ok(key) = guide_crypto::unb64(&checkpoint.key_id).map(|b| <[u8; 32]>::try_from(b.as_slice()).ok()) else {
        return Ok(false);
    };
    let Some(key) = key.and_then(|k| VerifyingKey::from_bytes(&k).ok()) else {
        return Ok(false);
    };
    let Ok(sig) = guide_crypto::unb64(&checkpoint.signature) else {
        return Ok(false);
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&sig) else {
        return Ok(false);
    };
    Ok(key
        .verify(&checkpoint_bytes(checkpoint.seq, &checkpoint.head_hash)?, &sig)
        .is_ok())
}
