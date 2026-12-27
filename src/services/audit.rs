//! Hash-chained audit log (section 4.3). Events are appended inside the caller's transaction.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use laravel::db;
use serde_json::{Map, Value, json};

use super::node_lock;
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
/// under `<data_dir>/checkpoints/` (meant to be copied off-node by the operator). Head, signature
/// and row belong to one write transaction: `serve` and `audit:checkpoint` run side by side, and
/// checkpoints must never go back. An unchanged head keeps its checkpoint.
pub async fn checkpoint() -> laravel::Result<Option<i64>> {
    let key = audit_key()?;
    let key_id = audit_public_key()?;
    let signed = super::support::tx(async |_| {
        let Some(head) = db::query!("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
            .select_one_as::<Head>()
            .await?
        else {
            return Ok(None);
        };
        let last = db::query!("SELECT MAX(seq) FROM checkpoints")
            .scalar::<Option<i64>>()
            .await?
            .flatten();
        let signature = b64(&key.sign(&checkpoint_bytes(head.seq, &head.hash)?).to_bytes());
        let at = now_ms();
        if last.is_none_or(|seq| seq < head.seq) {
            db::query!(
                "INSERT INTO checkpoints (seq, head_hash, signature, key_id, created_at)
                 VALUES ({head.seq}, {head.hash}, {signature}, {key_id}, {at})"
            )
            .insert()
            .await?;
        }
        Ok(Some((head, signature, at)))
    })
    .await
    .map_err(laravel::Error::from)?;
    let Some((head, signature, at)) = signed else {
        return Ok(None);
    };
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
    id: i64,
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

/// The last finished verification of this process, however old, without running one.
pub fn last_verified() -> Option<Verified> {
    VERIFIED.lock().unwrap().get(&super::support::data_dir()).cloned()
}

/// The result of a verification at most 60 s old, without running one.
pub fn verified_recently() -> Option<Verified> {
    last_verified().filter(|v| v.finished.elapsed() < VERIFY_REUSE)
}

/// Keep the result shown by the audit API at most a day old.
pub fn verify_daily() {
    if last_verified().is_none_or(|v| v.finished.elapsed() >= VERIFY_REUSE * 60 * 24) {
        verify_in_background();
    }
}

type Running = std::sync::Arc<tokio::sync::Mutex<()>>;

/// Held while the chain of a data directory is being verified: one run at a time.
fn running() -> Running {
    static RUNNING: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, Running>>> =
        std::sync::LazyLock::new(Default::default);
    RUNNING
        .lock()
        .unwrap()
        .entry(super::support::data_dir())
        .or_default()
        .clone()
}

async fn verify_and_keep() -> laravel::Result<Verified> {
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

/// Start a verification in the background and return at once; `last_verified` shows its result.
/// Does nothing while one is running.
pub fn verify_in_background() {
    let Ok(guard) = running().try_lock_owned() else { return };
    laravel::task::spawn(async move {
        let _guard = guard;
        match verify_and_keep().await {
            Ok(v) if v.report.ok() => {}
            Ok(v) => {
                tracing::error!(target: "guide::audit", problems = v.report.problems.len(), "audit chain verification found problems")
            }
            Err(error) => {
                tracing::error!(target: "guide::audit", error = %error, "audit chain verification failed")
            }
        }
    });
}

/// F-16: the audit API and the panel show the chain state without re-hashing the whole log on
/// every page: one full `verify` serves both for 60 s, also while new events arrive. A second caller
/// waits for the running one, and a caller that gives up does not stop it.
pub async fn verify_cached() -> laravel::Result<Verified> {
    if let Some(verified) = verified_recently() {
        return Ok(verified);
    }
    laravel::task::spawn(async {
        let running = running();
        let _guard = running.lock().await;
        match verified_recently() {
            Some(verified) => Ok(verified),
            None => verify_and_keep().await,
        }
    })
    .await
    .map_err(|e| laravel::Error::from(std::io::Error::other(e.to_string())))?
}

/// Rows read at a time: the log grows for years, and between two pages the node's only database
/// connection is free for requests.
const VERIFY_PAGE: i64 = 10_000;

/// As `verify`, against any number of externally kept checkpoints (`--checkpoint-dir`).
/// A chain whose oldest rows were archived (F-06) starts at a signed period record: its first
/// row must follow the period's last sequence number and link to the period's last hash.
pub async fn verify_all(external: Vec<Value>) -> laravel::Result<VerifyReport> {
    loop {
        let closed = last_closed().await?;
        let report = verify_pages(&external).await?;
        // A period closed under the scan took rows away before they were read: start again.
        if last_closed().await? == closed {
            return Ok(report);
        }
    }
}

async fn last_closed() -> laravel::Result<i64> {
    Ok(db::query!("SELECT COALESCE(MAX(last_seq), 0) FROM audit_periods")
        .scalar::<i64>()
        .await?
        .unwrap_or(0))
}

/// Hashing and signature checks grow with the log: not on an async thread.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> laravel::Result<T> + Send + 'static) -> laravel::Result<T> {
    laravel::task::spawn_blocking(work)
        .await
        .map_err(|e| laravel::Error::from(std::io::Error::other(e.to_string())))?
}

async fn verify_pages(external: &[Value]) -> laravel::Result<VerifyReport> {
    let trusted = audit_public_key()?;
    // Checkpoints before events: the event of a stored checkpoint is then in the log or in a period.
    let mut signed = Signed::default();
    let mut after = 0;
    loop {
        let page = db::query!(
            "SELECT id, seq, head_hash, signature, key_id FROM checkpoints WHERE id > {after} ORDER BY id LIMIT {VERIFY_PAGE}"
        )
        .select_as::<Checkpoint>()
        .await?;
        let Some(last) = page.last() else { break };
        after = last.id;
        let trusted = trusted.clone();
        signed = blocking(move || signed.add(page, &trusted, true)).await?;
    }
    let external = external
        .iter()
        .map(|value| Checkpoint {
            id: 0,
            seq: value["seq"].as_i64().unwrap_or(0),
            head_hash: value["headHash"].as_str().unwrap_or_default().into(),
            signature: value["signature"].as_str().unwrap_or_default().into(),
            key_id: value["keyId"].as_str().unwrap_or_default().into(),
        })
        .collect();
    let key = trusted.clone();
    signed = blocking(move || signed.add(external, &key, false)).await?;

    let periods = db::query!(
        "SELECT first_seq, last_seq, last_hash, archive_sha256, signature, key_id FROM audit_periods ORDER BY id"
    )
    .select_as::<Period>()
    .await?;
    let mut chain = Chain::start(&periods, &trusted, signed.heads.iter().map(|(seq, _)| *seq).collect())?;
    let mut after = chain.report.archived_to.unwrap_or(0);
    loop {
        // Rows the archive covers may still be present (see `close_period`); they are not read.
        let page = db::query!(
            "SELECT seq, event, prev_hash, hash FROM audit_events WHERE seq > {after} ORDER BY seq LIMIT {VERIFY_PAGE}"
        )
        .select_as::<Row>()
        .await?;
        let Some(last) = page.last() else { break };
        after = last.seq;
        chain = blocking(move || chain.add(page)).await?;
    }
    Ok(chain.finish(signed))
}

/// The checkpoints: verified one by one, of which only sequence number and hash are kept.
#[derive(Default)]
struct Signed {
    heads: Vec<(i64, String)>,
    max_seq: Option<i64>,
    last_seq: i64,
    problems: Vec<String>,
}

impl Signed {
    fn add(mut self, page: Vec<Checkpoint>, trusted: &str, stored: bool) -> laravel::Result<Self> {
        for checkpoint in page {
            // Every stored checkpoint is checked, so deleting or rewriting older ones is noticed too.
            if stored && checkpoint.seq < self.last_seq && !self.problems.iter().any(|p| p == OUT_OF_ORDER) {
                self.problems.push(OUT_OF_ORDER.into());
            }
            if stored {
                self.last_seq = checkpoint.seq;
            }
            self.max_seq = self.max_seq.max(Some(checkpoint.seq));
            if checkpoint.key_id != trusted || !signature_ok(&checkpoint)? {
                self.problems
                    .push(format!("checkpoint {}: signature invalid", checkpoint.seq));
            } else {
                self.heads.push((checkpoint.seq, checkpoint.head_hash));
            }
        }
        Ok(self)
    }
}

const OUT_OF_ORDER: &str = "checkpoints out of order";

/// The walk along the chain, page by page: it keeps the previous hash and those of the rows a
/// checkpoint names.
struct Chain {
    report: VerifyReport,
    prev: [u8; 32],
    expected_seq: i64,
    last_seq: i64,
    wanted: std::collections::HashSet<i64>,
    found: std::collections::HashMap<i64, String>,
}

impl Chain {
    fn start(periods: &[Period], trusted: &str, wanted: std::collections::HashSet<i64>) -> laravel::Result<Self> {
        let mut chain = Self {
            report: VerifyReport::default(),
            prev: [0; 32],
            expected_seq: 1,
            last_seq: 0,
            wanted,
            found: Default::default(),
        };
        let mut anchor: Option<&Period> = None;
        for period in periods {
            if period.key_id != trusted || !period_signature_ok(period)? {
                chain.report.problems.push(format!(
                    "period {}..{}: signature invalid",
                    period.first_seq, period.last_seq
                ));
            } else if period.first_seq != anchor.map_or(0, |a| a.last_seq) + 1 {
                chain.report.problems.push(format!(
                    "period {}..{}: does not follow the previous period",
                    period.first_seq, period.last_seq
                ));
            } else {
                anchor = Some(period);
            }
        }
        if let Some(anchor) = anchor {
            chain.prev = decode_hash(&anchor.last_hash)?;
            chain.expected_seq = anchor.last_seq + 1;
            chain.report.archived_to = Some(anchor.last_seq);
        }
        Ok(chain)
    }

    fn add(mut self, page: Vec<Row>) -> laravel::Result<Self> {
        let problems = &mut self.report.problems;
        for row in page {
            if row.seq != self.expected_seq {
                problems.push(format!(
                    "sequence gap: expected {}, found {}",
                    self.expected_seq, row.seq
                ));
            }
            if row.prev_hash != b64(&self.prev) {
                problems.push(format!("seq {}: previous hash does not match", row.seq));
            }
            let event: Value = serde_json::from_str(&row.event).unwrap_or(Value::Null);
            if event.get("seq").and_then(Value::as_i64) != Some(row.seq) {
                problems.push(format!("seq {}: event body sequence mismatch", row.seq));
            }
            let computed = guide_crypto::audit_next_hash(&self.prev, &event)?;
            if b64(&computed) != row.hash {
                problems.push(format!("seq {}: event modified (hash mismatch)", row.seq));
            }
            self.prev = decode_hash(&row.hash).unwrap_or(computed);
            self.expected_seq = row.seq + 1;
            self.last_seq = row.seq;
            self.report.events += 1;
            if self.wanted.contains(&row.seq) {
                self.found.insert(row.seq, row.hash.clone());
            }
            self.report.head_hash = Some(row.hash);
        }
        Ok(self)
    }

    fn finish(self, signed: Signed) -> VerifyReport {
        let mut report = self.report;
        report.checkpoint_seq = signed.max_seq;
        report.problems.extend(signed.problems);
        for (seq, head_hash) in signed.heads {
            match self.found.get(&seq) {
                // Covered by a signed, archived period: its rows live in the archive file.
                None if seq <= report.archived_to.unwrap_or(0) => {}
                None => report.problems.push(format!(
                    "truncated: checkpoint covers seq {seq} but log ends at {}",
                    self.last_seq
                )),
                Some(hash) if *hash != head_hash => {
                    report.problems.push(format!("checkpoint {seq}: head hash differs"))
                }
                _ => {}
            }
        }
        report
    }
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

/// F-06: close the audit period of every event older than `cutoff_ms`. Order: the rows are read and
/// must be complete and pass verification, a closing event and a checkpoint are appended, the rows
/// are written to a fsynced archive file under `<data_dir>/audit-archive/`, and one transaction then
/// stores the signed period and deletes the rows (the delete trigger admits only rows a period
/// covers). The newest row is never archived, so new events keep linking to the chain. One process
/// at a time: `Ok(None)` while another is closing.
pub async fn close_period(cutoff_ms: i64) -> laravel::Result<Option<(i64, i64)>> {
    let Some(_lock) = node_lock::try_lock(&super::support::data_dir(), node_lock::ARCHIVE_LOCK_FILE)? else {
        return Ok(None);
    };
    let closed = last_closed().await?;
    // Earlier versions deleted in a second step; rows left behind by an interruption are archived.
    if closed > 0 && oldest_seq().await?.is_some_and(|seq| seq <= closed) {
        db::query!("DELETE FROM audit_events WHERE seq <= {closed}")
            .delete()
            .await?;
    }
    let Some(oldest) = oldest_seq().await? else {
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
    let first = closed + 1;
    if oldest != first {
        // Rows are missing at the start of the log. Signing a period over the gap would hide it.
        tracing::error!(target: "guide::audit", expected = first, found = oldest, "audit period not closed: the log has a gap");
        return Ok(None);
    }
    let Some(last) = db::query!("SELECT MAX(seq) FROM audit_events WHERE at < {cutoff_ms}")
        .scalar::<Option<i64>>()
        .await?
        .flatten()
    else {
        return Ok(None);
    };
    let rows = db::query!(
        "SELECT seq, event, prev_hash, hash FROM audit_events WHERE seq BETWEEN {first} AND {last} ORDER BY seq"
    )
    .select_as::<Row>()
    .await?;
    if rows.len() as i64 != last - first + 1 {
        // Rows are missing, and an archive would hide it.
        tracing::error!(target: "guide::audit", first, last, found = rows.len(), "audit period not closed: the log has a gap");
        return Ok(None);
    }
    let mut archive = String::new();
    for row in &rows {
        archive.push_str(
            &json!({"seq": row.seq, "event": row.event, "prevHash": row.prev_hash, "hash": row.hash}).to_string(),
        );
        archive.push('\n');
    }
    let last_hash = rows.last().map(|row| row.hash.clone()).unwrap_or_default();
    let problems = period_problems(first, last, rows).await?;
    if !problems.is_empty() {
        tracing::error!(target: "guide::audit", first, last, ?problems, "audit period not closed: the log is damaged");
        return Ok(None);
    }
    let reason = format!("seq {first}..{last}");
    super::support::tx(async |_| {
        append(Event::new("audit.period.close").actor("system").reason(reason.as_str())).await?;
        Ok(())
    })
    .await
    .map_err(laravel::Error::from)?;
    checkpoint().await?;
    let digest = super::support::sha256_b64(archive.as_bytes());
    write_archive(&format!("period-{first:012}-{last:012}.jsonl"), archive.as_bytes())?;
    let key = audit_key()?;
    let signature = b64(&key.sign(&period_bytes(first, last, &last_hash, &digest)?).to_bytes());
    let key_id = audit_public_key()?;
    let at = now_ms();
    let stored = super::support::tx(async |_| {
        // Not every version takes the lock.
        if last_closed().await? != closed {
            return Ok(false);
        }
        db::query!(
            "INSERT INTO audit_periods (first_seq, last_seq, last_hash, archive_sha256, signature, key_id, closed_at)
             VALUES ({first}, {last}, {last_hash}, {digest}, {signature}, {key_id}, {at})"
        )
        .insert()
        .await?;
        db::query!("DELETE FROM audit_events WHERE seq <= {last}")
            .delete()
            .await?;
        Ok(true)
    })
    .await
    .map_err(laravel::Error::from)?;
    Ok(stored.then_some((first, last)))
}

/// What a verification finds in the rows of a period about to be closed (all of `first..=last`):
/// later ones trust the period and read neither its rows nor the checkpoints it covers. A checkpoint
/// with a bad signature is not listed here, because every verification goes on reporting it.
async fn period_problems(first: i64, last: i64, rows: Vec<Row>) -> laravel::Result<Vec<String>> {
    let before = db::query!("SELECT last_hash FROM audit_periods ORDER BY last_seq DESC LIMIT 1")
        .scalar::<String>()
        .await?;
    let prev = match before.as_deref().map(decode_hash) {
        None => [0; 32],
        Some(Ok(hash)) => hash,
        Some(Err(_)) => return Ok(vec!["the hash of the previous period is unreadable".into()]),
    };
    let checkpoints = db::query!(
        "SELECT id, seq, head_hash, signature, key_id FROM checkpoints WHERE seq BETWEEN {first} AND {last} ORDER BY id"
    )
    .select_as::<Checkpoint>()
    .await?;
    let trusted = audit_public_key()?;
    blocking(move || {
        let mut signed = Signed::default().add(checkpoints, &trusted, false)?;
        signed.problems.clear();
        let chain = Chain {
            report: VerifyReport::default(),
            prev,
            expected_seq: first,
            last_seq: first - 1,
            wanted: signed.heads.iter().map(|(seq, _)| *seq).collect(),
            found: Default::default(),
        };
        // An event that cannot even be hashed is damage too, not a reason to stop the worker's pass.
        Ok(match chain.add(rows) {
            Ok(chain) => chain.finish(signed).problems,
            Err(error) => vec![error.to_string()],
        })
    })
    .await
}

/// Call with the archive lock held. A file of this name that no period covers comes from a close
/// that was cut short, or, after a restore, from the history the restore replaced. Unless it is the
/// same archive it is kept under another name: it may be the only copy of its events.
fn write_archive(name: &str, bytes: &[u8]) -> laravel::Result<()> {
    let dir = super::support::data_dir().join("audit-archive");
    let file = dir.join(name);
    match std::fs::read(&file) {
        Ok(existing) if existing != bytes => std::fs::rename(&file, dir.join(format!("onceki-{}-{name}", now_ms())))?,
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    // What a write cut short left behind.
    for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        if entry.path().extension().is_some_and(|x| x == "tmp") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    Ok(guide_pki::write_file(&file, bytes, 0o600)?)
}

async fn oldest_seq() -> laravel::Result<Option<i64>> {
    db::query!("SELECT seq FROM audit_events ORDER BY seq LIMIT 1")
        .scalar::<i64>()
        .await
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
