use std::io::{BufRead, IsTerminal, Read};
use std::path::PathBuf;

use laravel::console::{Console, command};

use crate::services::support::data_dir;
use crate::services::{audit, identity};
use crate::transfers::cleanup;

/// A new password: asked twice on a terminal, otherwise one line of standard input.
async fn read_password(console: &mut Console, question: &str) -> laravel::Result<Option<String>> {
    if std::io::stdin().is_terminal() {
        let first = console.password(question).required(true).await?;
        let second = console.password("Parola (tekrar)").required(true).await?;
        if first != second {
            console.error("Parolalar eşleşmiyor.");
            return Ok(None);
        }
        return Ok(Some(first));
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()))
}

/// Fingerprint and end (Unix ms) of a certificate file.
fn certificate_file(path: PathBuf) -> laravel::Result<(String, Option<i64>)> {
    let pem = std::fs::read_to_string(path)?;
    let end = guide_pki::cert_info_pem(&pem)?.not_after * 1000;
    Ok((guide_pki::fingerprint_pem(&pem)?, Some(end)))
}

/// Create the first administrator (only while no active administrator exists).
#[command("admin:create")]
pub async fn create_admin(
    /// Login name.
    #[arg(long)]
    username: String,
    /// Display name.
    #[arg(long)]
    display_name: Option<String>,
    /// Fingerprint (base64url SHA-256 of DER) of the administrator browser certificate.
    // base64url may start with '-': accept it as a value, not as an option.
    #[arg(long, allow_hyphen_values = true)]
    cert_fingerprint: Option<String>,
    /// Or: path to the administrator browser certificate (PEM).
    #[arg(long)]
    cert: Option<PathBuf>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let certificate = match (cert_fingerprint, cert) {
        (Some(fp), _) => Some((fp, None)),
        (None, Some(path)) => Some(certificate_file(path)?),
        (None, None) => None,
    };
    if identity::active_admins().await? > 0 {
        console.error("Etkin bir yönetici zaten var; admin:create yalnız ilk kurulumda çalışır.");
        return Ok(1);
    }
    let Some(password) = read_password(console, "Yönetici parolası").await? else {
        return Ok(1);
    };
    let display = display_name.unwrap_or_else(|| username.clone());
    let fingerprint = certificate.as_ref().map(|(fp, _)| fp.clone());
    match identity::create_first_admin(&username, &display, password, fingerprint).await {
        Ok(id) => {
            if let Some((fingerprint, end)) = certificate {
                identity::keep_admin_cert_end(&id, &fingerprint, end).await?;
            }
            console.success(format!("Yönetici oluşturuldu: {id}"));
            Ok(0)
        }
        Err(error) => {
            console.error(format!("Yönetici oluşturulamadı: {}", error.code));
            Ok(1)
        }
    }
}

/// Create the lab CA (separate directory, key 0600) and the edge server certificate.
#[command("pki:init")]
pub async fn pki_init(
    /// Directory for the CA certificate and private key (keep off the edge in production;
    /// required in production, never inside GUIDE_DATA_DIR).
    #[arg(long)]
    ca_dir: Option<PathBuf>,
    /// Extra server names (DNS or IP) besides guide.test, localhost, 127.0.0.1.
    #[arg(long)]
    name: Vec<String>,
    /// ADR 0005: create an offline root (pathLen 1) able to sign one issuing CA
    /// (`pki:issue-intermediate`). Run on the offline CA host, never on the edge.
    #[arg(long)]
    root: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let ca_dir = match checked_ca_dir(ca_dir) {
        Ok(dir) => dir,
        Err(message) => {
            console.error(message);
            return Ok(1);
        }
    };
    let paths = guide_pki::CaPaths::in_dir(&ca_dir);
    let ca = if paths.key.exists() {
        console.info("Mevcut CA kullanılıyor.");
        guide_pki::Ca::load(&paths)?
    } else {
        let ca = if root {
            guide_pki::Ca::generate_root("GUIDE Root CA")?
        } else {
            guide_pki::Ca::generate("GUIDE Lab CA")?
        };
        ca.save(&paths)?;
        ca
    };
    let pki = data_dir().join("pki");
    if pki.join("server.key").exists() {
        console.info("Sunucu sertifikası zaten var; değiştirilmedi.");
    } else {
        let mut names: Vec<&str> = guide_pki::DEFAULT_SERVER_NAMES.to_vec();
        names.extend(name.iter().map(String::as_str));
        let (cert, key) = ca.issue_server(&names)?;
        guide_pki::write_file(&pki.join("server.crt"), cert.as_bytes(), 0o644)?;
        guide_pki::write_file(&pki.join("server.key"), key.as_bytes(), 0o600)?;
    }
    guide_pki::write_file(&pki.join("ca.crt"), ca.cert_pem.as_bytes(), 0o644)?;
    console.success(format!("CA parmak izi: {}", ca.fingerprint()?));
    console.line(format!("CA: {}", paths.cert.display()));
    console.line(format!("Sunucu: {}", pki.join("server.crt").display()));
    Ok(0)
}

/// ADR 0005: issue the edge's constrained issuing CA from the offline root (pathLen 0, name
/// constraints, keyCertSign + cRLSign, EKU clientAuth, at most one year). Copy the chain and the
/// key to the edge as GUIDE_ISSUING_CA_CERT / GUIDE_ISSUING_CA_KEY (0600, outside the data dir).
#[command("pki:issue-intermediate")]
pub async fn pki_issue_intermediate(
    /// Directory of the root CA created with `pki:init --root`.
    #[arg(long)]
    ca_dir: Option<PathBuf>,
    /// Permitted DNS subtree(s) (nameConstraints), e.g. the organisation's domain.
    #[arg(long, default_value = "guide.test")]
    domain: Vec<String>,
    /// Lifetime in days (1..=365).
    #[arg(long, default_value_t = 365)]
    days: i64,
    /// Output chain (issuing CA + root). Default outside production: <data>/keys/issuing-ca.crt.
    #[arg(long)]
    out_cert: Option<PathBuf>,
    /// Output key (0600). Default outside production: <data>/keys/issuing-ca.key.
    #[arg(long)]
    out_key: Option<PathBuf>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let ca_dir = match checked_ca_dir(ca_dir) {
        Ok(dir) => dir,
        Err(message) => {
            console.error(message);
            return Ok(1);
        }
    };
    let production = crate::config::guide::is_strict();
    let keys = data_dir().join("keys");
    let (out_cert, out_key) = match (out_cert, out_key) {
        (Some(cert), Some(key)) => (cert, key),
        (None, None) if !production => (keys.join("issuing-ca.crt"), keys.join("issuing-ca.key")),
        _ => {
            console.error("Üretimde --out-cert ve --out-key açıkça verilmeli (anahtar edge veri dizini dışında).");
            return Ok(1);
        }
    };
    if production && out_key.starts_with(data_dir()) {
        console.error("Ara CA anahtarı edge veri dizininin içinde olamaz (ADR 0005).");
        return Ok(1);
    }
    let root = guide_pki::Ca::load(&guide_pki::CaPaths::in_dir(&ca_dir))?;
    let domains: Vec<&str> = domain.iter().map(String::as_str).collect();
    let issuing = match root.issue_intermediate("GUIDE Edge Issuing CA", &domains, days) {
        Ok(issuing) => issuing,
        Err(error) => {
            console.error(format!(
                "Ara CA üretilemedi: {error}. Kök `pki:init --root` ile oluşturulmalı."
            ));
            return Ok(1);
        }
    };
    issuing.save(&out_cert, &out_key)?;
    console.success(format!("Ara CA parmak izi: {}", issuing.fingerprint()?));
    console.line(format!("Zincir: {}", out_cert.display()));
    console.line(format!("Anahtar (0600): {}", out_key.display()));
    Ok(0)
}

/// Sign a device (or admin browser) CSR with the lab CA.
#[command("pki:issue-device")]
pub async fn pki_issue_device(
    /// CSR in PEM format.
    #[arg(long)]
    csr: Option<PathBuf>,
    /// Certificate subject name.
    #[arg(long)]
    label: String,
    /// Output certificate path.
    #[arg(long)]
    out: PathBuf,
    #[arg(long)] ca_dir: Option<PathBuf>,
    /// Without --csr: generate the key on this CA host (administrator browser certificate only;
    /// device keys must be generated on the device, section 4.1.3).
    #[arg(long)]
    allow_ca_host_key: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let ca_dir = match checked_ca_dir(ca_dir) {
        Ok(dir) => dir,
        Err(message) => {
            console.error(message);
            return Ok(1);
        }
    };
    let ca = guide_pki::Ca::load(&guide_pki::CaPaths::in_dir(&ca_dir))?;
    let csr_pem = match csr {
        Some(path) => std::fs::read_to_string(path)?,
        None if !allow_ca_host_key => {
            console.error("--csr gerekli: cihaz anahtarı cihazda üretilmeli. Yalnız yönetici tarayıcı sertifikası için --allow-ca-host-key kullanın.");
            return Ok(1);
        }
        None => {
            console.warn(format!(
                "UYARI: özel anahtar CA makinesinde üretiliyor ({}). Yalnız yönetici tarayıcısı için; tarayıcıya aktarınca dosyayı silin.",
                out.with_extension("key").display()
            ));
            let (csr, key) = guide_pki::device_csr(&label)?;
            guide_pki::write_file(&out.with_extension("key"), key.as_bytes(), 0o600)?;
            csr
        }
    };
    let cert = ca.sign_device_csr(&csr_pem, &label)?;
    guide_pki::write_file(&out, cert.as_bytes(), 0o644)?;
    console.success(format!("Sertifika parmak izi: {}", guide_pki::fingerprint_pem(&cert)?));
    Ok(0)
}

/// The CA directory must be explicit in production and never inside the edge data directory
/// (section 4.1.1: the CA private key does not belong on the edge).
fn checked_ca_dir(ca_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    let dir = match ca_dir {
        Some(dir) => dir,
        None if crate::config::guide::is_strict() => {
            return Err("Üretimde --ca-dir açıkça verilmeli (edge dışında bir dizin).".into());
        }
        None => PathBuf::from("storage/ca"),
    };
    let absolute = |p: &std::path::Path| {
        let p = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir().unwrap_or_default().join(p)
        };
        let mut out = PathBuf::new();
        for part in p.components() {
            match part {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other),
            }
        }
        // Resolve symlinks (e.g. /var → /private/var) on the longest existing prefix.
        let mut existing = out.clone();
        let mut rest = Vec::new();
        while !existing.exists() {
            match existing.file_name() {
                Some(name) => rest.push(name.to_owned()),
                None => break,
            }
            existing.pop();
        }
        let mut resolved = std::fs::canonicalize(&existing).unwrap_or(existing);
        resolved.extend(rest.iter().rev());
        resolved
    };
    let (ca, data) = (absolute(&dir), absolute(&data_dir()));
    if ca.starts_with(&data) {
        return Err(format!(
            "--ca-dir edge veri dizininin ({}) içinde olamaz.",
            data.display()
        ));
    }
    Ok(dir)
}

/// Verify the audit hash chain (modification, gaps, truncation behind checkpoints).
#[command("audit:verify")]
pub async fn audit_verify(
    /// An externally kept checkpoint JSON file.
    #[arg(long)]
    checkpoint: Option<PathBuf>,
    /// A directory of exported checkpoints (`audit:checkpoint --export-dir`); all are verified.
    #[arg(long)]
    checkpoint_dir: Option<PathBuf>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let mut external = Vec::new();
    if let Some(path) = checkpoint {
        external.push(serde_json::from_str(&std::fs::read_to_string(path)?)?);
    }
    let mut unreadable = Vec::new();
    if let Some(dir) = checkpoint_dir {
        for entry in audit::read_checkpoint_dir(&dir)? {
            match entry {
                Ok(value) => external.push(value),
                Err(problem) => unreadable.push(problem),
            }
        }
    }
    let mut report = audit::verify_all(external).await?;
    report.problems.extend(unreadable);
    console.line(serde_json::to_string_pretty(&report)?);
    if report.ok() {
        console.success("Denetim zinciri doğrulandı.");
        Ok(0)
    } else {
        console.error("Denetim zincirinde tutarsızlık var.");
        Ok(1)
    }
}

/// Sign an audit checkpoint with the separate audit key.
/// With `--export-dir`, also copy it atomically to an off-node mount (F-07) after verifying that
/// the checkpoints already there continue this chain. The directory is never created.
#[command("audit:checkpoint")]
pub async fn audit_checkpoint(
    /// Off-node target (e.g. /mnt/guide-audit); must exist.
    #[arg(long)]
    export_dir: Option<PathBuf>,
    console: &mut Console,
) -> laravel::Result<u8> {
    if let Some(dir) = export_dir {
        return match audit::export_checkpoint(&dir).await {
            Ok(seq) => {
                console.success(format!(
                    "Kontrol noktası seq {seq} {} dizinine aktarıldı.",
                    dir.display()
                ));
                Ok(0)
            }
            Err(error) => {
                tracing::error!(target: "guide::audit", error = %error, "audit checkpoint export failed");
                console.error(format!("Kontrol noktası aktarılamadı: {error}"));
                Ok(1)
            }
        };
    }
    match audit::checkpoint().await? {
        Some(seq) => console.success(format!("Kontrol noktası: seq {seq}")),
        None => console.info("Denetim kaydı yok."),
    }
    Ok(0)
}

/// Local network recovery: clear the policy allow-list (private default applies) or set it.
/// Runs only from the node's console; there is no HTTP equivalent.
#[command("admin:recover-network")]
pub async fn recover_network(
    /// Networks to allow instead of the private default (repeatable).
    #[arg(long)]
    cidr: Vec<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    match crate::services::settings::recover_network(cidr).await {
        Ok(view) => {
            let shown = if view.allowed_cidrs.is_empty() {
                crate::services::auth::DEFAULT_CIDRS.join(", ")
            } else {
                view.allowed_cidrs.join(", ")
            };
            console.success(format!("Ağ politikası sıfırlandı (sürüm {}): {shown}", view.version));
            Ok(0)
        }
        Err(error) => {
            console.error(format!("Kurtarma başarısız: {}", error.code));
            Ok(1)
        }
    }
}

/// Local console only: replace an administrator's browser certificate (lost or renewed browser
/// certificate). There is no HTTP equivalent; the change is audited and ends the admin's sessions.
#[command("admin:set-cert")]
pub async fn set_cert(
    #[arg(long)] username: String,
    /// New administrator browser certificate (PEM).
    #[arg(long)]
    cert: Option<PathBuf>,
    /// Or its fingerprint (base64url SHA-256 of DER).
    // base64url may start with '-': accept it as a value, not as an option.
    #[arg(long, allow_hyphen_values = true)]
    cert_fingerprint: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let (fingerprint, end) = match (cert_fingerprint, cert) {
        (Some(fp), None) => (fp, None),
        (None, Some(path)) => certificate_file(path)?,
        _ => {
            console.error("--cert veya --cert-fingerprint (yalnız biri) gerekli.");
            return Ok(1);
        }
    };
    match identity::set_admin_cert(&username, &fingerprint, end).await {
        Ok(_) => {
            console.success(format!("Yönetici tarayıcı sertifikası güncellendi: {fingerprint}"));
            Ok(0)
        }
        Err(error) => {
            console.error(format!("Güncellenemedi: {}", error.code));
            Ok(1)
        }
    }
}

/// Local console only: a new password for an administrator who lost it (the panel cannot help the
/// only one). The change is audited and ends the administrator's sessions.
#[command("admin:set-password")]
pub async fn set_password(#[arg(long)] username: String, console: &mut Console) -> laravel::Result<u8> {
    let Some(password) = read_password(console, "Yeni parola").await? else {
        return Ok(1);
    };
    match identity::set_admin_password(&username, password).await {
        Ok(_) => {
            console.success("Parola değişti; açık oturumlar kapatıldı.");
            Ok(0)
        }
        Err(error) => {
            console.error(match error.code {
                "ldap_managed" => "Parola kurum dizininde yönetilir.".to_string(),
                "not_found" => "Kullanıcı bulunamadı.".to_string(),
                "not_admin" => "Bu hesap yönetici değil. Parolasını panelden değiştirin.".to_string(),
                "weak_password" => "Parola en az 10 karakter olmalıdır.".to_string(),
                code => format!("Parola değiştirilemedi: {code}"),
            });
            Ok(1)
        }
    }
}

/// Local console: convert a local account to a directory (LDAP) account. The last active local
/// administrator is refused (ADR 0005: local recovery stays possible).
#[command("admin:convert-ldap")]
pub async fn convert_ldap(#[arg(long)] username: String, console: &mut Console) -> laravel::Result<u8> {
    let Some(user) = crate::services::auth::find_user_by_name(&username).await? else {
        console.error("Kullanıcı bulunamadı.");
        return Ok(1);
    };
    match crate::services::ldap::convert_to_ldap("console", &user.id).await {
        Ok(()) => {
            console.success(format!(
                "{username} artık dizin (LDAP) hesabı; yerel parola kaldırıldı."
            ));
            Ok(0)
        }
        Err(error) => {
            console.error(format!("Dönüştürülemedi: {}", error.code));
            Ok(1)
        }
    }
}

/// Run one cleanup pass now. While the system clock is in doubt it expires and deletes nothing by age,
/// like the worker of `serve`, and fails.
#[command("guide:cleanup")]
pub async fn run_cleanup(console: &mut Console) -> laravel::Result<u8> {
    use crate::transfers::clock;
    let report = cleanup::sweep().await.map_err(laravel::Error::from)?;
    console.line(serde_json::to_string(&report)?);
    if clock::paused() {
        console.error(format!(
            "Sistem saati şüpheli: süresi dolan hiçbir şey silinmedi. Önce saati ve NTP'yi düzeltin. Saatin doğru olduğundan eminseniz {} dosyasını silip komutu yeniden çalıştırın.",
            crate::services::support::data_dir().join(clock::LAST_SEEN_FILE).display()
        ));
        return Ok(1);
    }
    Ok(0)
}

/// Guide 9: encrypted, consistent online backup of the node database (`VACUUM INTO`). The
/// encrypted queue and message content are excluded; keys are files and are backed up apart.
#[command("backup:create")]
pub async fn backup_create(
    /// Output file (written 0600).
    #[arg(long)]
    out: PathBuf,
    /// Key file: 32 raw bytes, or a passphrase (≥ 12 characters, Argon2id).
    #[arg(long)]
    key_file: PathBuf,
    database: laravel::container::Inject<laravel::db::DatabaseManager>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let secret = guide_crypto::zeroize::Zeroizing::new(std::fs::read(&key_file)?);
    match crate::services::backup::create(&database, &secret, &out).await {
        Ok(bytes) => {
            console.success(format!(
                "Yedek yazıldı: {} ({bytes} bayt, şifreli; kuyruk ve içerik hariç)",
                out.display()
            ));
            Ok(0)
        }
        Err(error) => {
            console.error(format!("Yedek alınamadı: {error}"));
            Ok(1)
        }
    }
}

/// Guide 9: restore a `backup:create` file. Needs the writer lock (no `serve` running). Every
/// session ends, every device waits for approval again and service keys are revoked; open
/// transfers and unpurged messages become `RESTORED_WITHOUT_DATA`; deleted content is not brought
/// back.
#[command("backup:restore")]
pub async fn backup_restore(
    /// Backup file.
    #[arg(long = "in")]
    input: PathBuf,
    #[arg(long)] key_file: PathBuf,
    /// Restore even if the database in the backup fails its integrity check.
    #[arg(long)]
    force: bool,
    database: laravel::container::Inject<laravel::db::DatabaseManager>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let secret = guide_crypto::zeroize::Zeroizing::new(std::fs::read(&key_file)?);
    match crate::services::backup::restore(&database, &secret, &input, force).await {
        Ok(report) => {
            console.success(format!(
                "Geri yüklendi: {}",
                serde_json::to_string(&report).unwrap_or_default()
            ));
            if !report.integrity_problems.is_empty() {
                console.warn("Bozuk yedek --force ile yüklendi. Bozulan kayıtlar eksik ya da hatalı olabilir.");
            }
            if !report.pending_migrations.is_empty() {
                console.warn(format!(
                    "Yedek daha eski bir sürümden: {} göç eksik. Bu sürümle devam edecekseniz `serve` öncesinde `migrate --force` çalıştırın.",
                    report.pending_migrations.len()
                ));
            }
            console.warn("Bütün cihazlar onay bekliyor: panelde Cihazlar sayfasında parmak izini karşılaştırıp yeniden onaylayın, yedekten sonra iptal ettiğiniz cihazları onaylamayın. Yeni kayıt kodu gerekmez. Servis anahtarları iptal edildi; yenilerini üretin.");
            console.warn(format!(
                "Panele girebilen yöneticiler: {}. Yedekten sonra kilitlediğiniz bir hesap varsa şimdi yeniden kilitleyin; değiştirdiğiniz yönetici sertifikasını (admin:set-cert) ve parolaları yeniden değiştirin.",
                if report.active_admins.is_empty() { "yok (admin:set-cert ile sertifika tanımlayın)".to_string() } else { report.active_admins.join(", ") }
            ));
            console.warn("Dış denetim kontrol noktası yedekten ileride ise `audit:verify` başarısız olur (beklenen: kayıp aralık görünür kalır).");
            Ok(0)
        }
        Err(error) => {
            console.error(format!("Geri yükleme başarısız: {error}"));
            Ok(1)
        }
    }
}

/// Encrypt an archive read from standard input with the backup key (`ops/backup.sh`: closed audit
/// periods and checkpoints).
#[command("backup:seal-archive")]
pub async fn backup_seal_archive(
    /// Output file (written 0600).
    #[arg(long)]
    out: PathBuf,
    /// The backup key file (see backup:create).
    #[arg(long)]
    key_file: PathBuf,
    console: &mut Console,
) -> laravel::Result<u8> {
    let mut plain = Vec::new();
    std::io::stdin().lock().read_to_end(&mut plain)?;
    if plain.is_empty() {
        console.error("Standart girdi boş; arşiv yazılmadı.");
        return Ok(1);
    }
    let secret = guide_crypto::zeroize::Zeroizing::new(std::fs::read(&key_file)?);
    let sealed = crate::services::backup::seal_archive(&secret, &plain)?;
    guide_pki::write_file(&out, &sealed, 0o600)?;
    console.success(format!("Şifreli arşiv yazıldı: {}", out.display()));
    Ok(0)
}

/// Decrypt a `backup:seal-archive` file.
#[command("backup:open-archive")]
pub async fn backup_open_archive(
    /// Encrypted archive.
    #[arg(long = "in")]
    input: PathBuf,
    /// Output file (written 0600).
    #[arg(long)]
    out: PathBuf,
    #[arg(long)] key_file: PathBuf,
    console: &mut Console,
) -> laravel::Result<u8> {
    let secret = guide_crypto::zeroize::Zeroizing::new(std::fs::read(&key_file)?);
    match crate::services::backup::open_archive(&secret, &std::fs::read(&input)?) {
        Ok(plain) => {
            guide_pki::write_file(&out, &plain, 0o600)?;
            console.success(format!("Arşiv açıldı: {}", out.display()));
            Ok(0)
        }
        Err(error) => {
            console.error(format!("Arşiv açılamadı: {error}"));
            Ok(1)
        }
    }
}
