//! `guide` CLI — headless GUIDE client. Output is Turkish; `--json` is machine-readable.

// `ClientError` is the library's public error, matched field by field by guide-desktop; boxing its
// large variants would break that consumer, so the CLI accepts the size.
#![allow(clippy::result_large_err)]

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use guide_client::localstore::SenderTrust;
use guide_client::profile::{TrustStatus, TrustStore};
use guide_client::{ClientError, Guide, PendingTrust, Profile, Progress, SharedFile, TrustDecision, os_keystore};
use serde_json::json;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "guide", version, about = "GUIDE güvenli dosya aktarımı istemcisi")]
struct Cli {
    /// Profil adı (ör. alice). Dizin: GUIDE_PROFILE_DIR veya uygulama veri dizini.
    #[arg(long, global = true, default_value = "default")]
    profile: String,
    /// Makinece okunur JSON çıktı.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Profili kur: edge adresi ve kurum CA dosyası.
    Init {
        #[arg(long)]
        edge: String,
        #[arg(long)]
        ca: PathBuf,
    },
    /// Cihazda TLS anahtarı üret (korumalı depoya) ve CSR dosyasını yaz.
    Csr,
    /// Kurumca imzalanmış cihaz sertifikasını içe al.
    ImportCert {
        cert: PathBuf,
    },
    /// Edge sağlık durumu.
    Health,
    /// Cihaz kaydı (ADR 0005): cihazda TLS anahtarı + CSR üretir, kodu ve parolayı gönderir,
    /// yönetici onayını bekler. `--wait` tek başına bekleyen kaydı yoklar. Profilde içe alınmış
    /// sertifika varsa eski elle akış (`csr` + `import-cert`) kullanılır.
    /// Parola terminalden veya stdin'den okunur.
    Enroll {
        #[arg(long)]
        code: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long = "device-name")]
        device_name: Option<String>,
        /// Yönetici onayına kadar yokla (sertifikayı otomatik kurar).
        #[arg(long)]
        wait: bool,
        /// Yoklama zaman aşımı (saniye).
        #[arg(long, default_value_t = 900)]
        timeout: u64,
        /// Yeniden kayıt (ADR 0008): sertifika geçersiz/iptal edildiyse (yönetici eski cihazı
        /// iptal etti) eski TLS anahtarını, sertifikayı ve oturumu atar, yeni cihaz anahtarlarıyla
        /// yeni kayıt açar. Yeni kayıt kodu gerekir.
        #[arg(long, requires = "code")]
        reenroll: bool,
    },
    /// Cihaz sertifikasını mevcut mTLS oturumu üzerinden yenile.
    RenewCert,
    /// Oturum aç. Parola terminalden veya stdin'den okunur.
    Login {
        #[arg(long)]
        user: Option<String>,
    },
    Logout,
    Whoami,
    /// İzinli alıcı dizini.
    Directory {
        #[arg(long)]
        q: Option<String>,
    },
    /// Dosya gönder.
    Send {
        #[arg(long)]
        to: String,
        /// İlk kez görülen alıcı parmak izini onayla.
        #[arg(long)]
        trust: bool,
        /// Değişmiş alıcı parmak izini yeniden onayla.
        #[arg(long = "trust-new-key")]
        trust_new_key: bool,
        file: PathBuf,
    },
    /// Gelen aktarımlar.
    Inbox,
    /// Giden aktarımlar.
    Outbox,
    /// Aktarımı kabul et, indir, doğrula ve hedef dizine kaydet.
    Receive {
        id: Uuid,
        #[arg(long)]
        dir: PathBuf,
        /// Gönderenin değişmiş parmak izini onayla (ayrı kanaldan doğruladığınız izin kendisi).
        #[arg(long = "trust-new-key", value_name = "PARMAK_IZI")]
        trust_new_key: Option<String>,
    },
    Reject {
        id: Uuid,
    },
    /// Çevrimiçi kal, olayları dinle; isteğe bağlı otomatik kabul.
    Watch {
        #[arg(long = "auto-accept", requires = "dir")]
        auto_accept: bool,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    Status {
        id: Uuid,
    },
    Cancel {
        id: Uuid,
    },
    /// Yarım kalan alma/gönderme işlerini sürdür.
    Resume,
    /// Uçtan uca şifreli kişisel ve grup mesajlaşması.
    Chat {
        #[command(subcommand)]
        cmd: ChatCmd,
    },
}

#[derive(Subcommand)]
enum ChatCmd {
    /// Konuşmalar (yerel okunmamış sayısıyla).
    List,
    /// Kişisel konuşma aç (varsa mevcut olan döner).
    New {
        #[arg(long)]
        with: String,
    },
    /// Grup oluştur.
    Group {
        #[arg(long)]
        title: String,
        /// Virgülle ayrılmış kullanıcılar (ad veya kimlik).
        #[arg(long, value_delimiter = ',')]
        members: Vec<String>,
    },
    /// Mesaj gönder (isteğe bağlı dosya: alıcı cihaz başına ayrı aktarım).
    Send {
        conversation: String,
        text: String,
        #[arg(long = "reply-to")]
        reply_to: Option<Uuid>,
        #[arg(long)]
        file: Option<PathBuf>,
        /// Ayrı kanaldan doğrulanmış parmak izi: <cihazKimliği>=<parmakİzi> (tekrarlanabilir).
        #[arg(long = "trust")]
        trust: Vec<String>,
    },
    /// Mesajları çek, doğrula ve göster (okundu işaretlenir).
    Read { conversation: String },
    /// Grup üyeleri; sahipse --add/--remove.
    Members {
        conversation: String,
        #[arg(long, value_delimiter = ',')]
        add: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        remove: Vec<String>,
    },
    /// Gruptan ayrıl.
    Leave { conversation: String },
    /// Okunamayan yerel mesaj deposunu kurtar: okunabilen kayıtlar kalır, bozuk dosya saklanır.
    Recover,
}

fn read_password(prompt: &str) -> std::io::Result<String> {
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)
    } else {
        let mut s = String::new();
        std::io::stdin().lock().read_line(&mut s)?;
        Ok(s.trim_end_matches(['\r', '\n']).to_owned())
    }
}

fn confirm(question: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("{question} [evet/hayır]: ");
    let _ = std::io::stderr().flush();
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    matches!(s.trim().to_lowercase().as_str(), "evet" | "e")
}

struct Out {
    json: bool,
}

impl Out {
    fn emit(&self, v: serde_json::Value, human: impl FnOnce() -> String) {
        if self.json {
            println!("{v}");
        } else {
            println!("{}", human());
        }
    }
}

fn progress_sink(json: bool) -> guide_client::ProgressSink {
    Arc::new(move |p: &Progress| {
        if json {
            let v = match p {
                Progress::Sealing {
                    transfer_id,
                    done,
                    total,
                } => json!({"event":"sealing","transferId":transfer_id,"done":done,"total":total}),
                Progress::Uploading {
                    transfer_id,
                    done,
                    total,
                } => json!({"event":"uploading","transferId":transfer_id,"done":done,"total":total}),
                Progress::Downloading {
                    transfer_id,
                    done,
                    total,
                } => json!({"event":"downloading","transferId":transfer_id,"done":done,"total":total}),
                Progress::State {
                    transfer_id,
                    state,
                    route,
                } => json!({"event":"state","transferId":transfer_id,"state":state,"route":route}),
                Progress::RouteFallback { transfer_id, reason } => {
                    json!({"event":"routeFallback","transferId":transfer_id,"reason":reason})
                }
                Progress::Published { transfer_id, path } => {
                    json!({"event":"published","transferId":transfer_id,"path":path})
                }
                Progress::ReceiptSent { transfer_id } => json!({"event":"receiptSent","transferId":transfer_id}),
                Progress::ReceiptPending { transfer_id, error } => {
                    json!({"event":"receiptPending","transferId":transfer_id,"error":error})
                }
                Progress::Event { kind, transfer_id } => json!({"event":"ws","type":kind,"transferId":transfer_id}),
                Progress::Reconnecting { attempt, delay_ms } => {
                    json!({"event":"reconnecting","attempt":attempt,"delayMs":delay_ms})
                }
                Progress::ReceiveFailed {
                    transfer_id,
                    code,
                    suggestion,
                } => json!({"event":"receiveFailed","transferId":transfer_id,"code":code,"suggestion":suggestion}),
                Progress::SendStarted { transfer_id, .. } => json!({"event":"sendStarted","transferId":transfer_id}),
                Progress::MessagesSynced {
                    new,
                    conversations,
                    failed,
                } => json!({"event":"messagesSynced","new":new,"conversations":conversations,"failed":failed}),
                Progress::MessageSent {
                    conversation_id,
                    message_id,
                } => json!({"event":"messageSent","conversationId":conversation_id,"messageId":message_id}),
                Progress::ConversationChanged { conversation_id } => {
                    json!({"event":"conversationChanged","conversationId":conversation_id})
                }
                Progress::ReceiptsChanged { conversation_id } => {
                    json!({"event":"receiptsChanged","conversationId":conversation_id})
                }
                Progress::DirectPath { evidence } => json!({"event":"directPath","evidence":evidence}),
            };
            eprintln!("{v}");
        } else {
            let s = match p {
                Progress::Sealing { done, total, .. } => format!("Şifreleniyor {done}/{total}"),
                Progress::Uploading { done, total, .. } => format!("Yükleniyor {done}/{total}"),
                Progress::Downloading { done, total, .. } => format!("İndiriliyor ve doğrulanıyor {done}/{total}"),
                Progress::State {
                    transfer_id,
                    state,
                    route,
                } => format!("{transfer_id}: {} (rota {route:?})", state.as_str()),
                Progress::RouteFallback { reason, .. } => {
                    format!("Doğrudan yol yok ({reason:?}); HTTPS/TCP'ye geçiliyor")
                }
                Progress::Published { path, .. } => format!("Kaydedildi: {}", path.display()),
                Progress::ReceiptSent { .. } => "Teslim makbuzu gönderildi".into(),
                Progress::ReceiptPending { .. } => {
                    "Kaydedildi, teslim onayı alınamadı (`guide resume` ile yeniden denenecek)".into()
                }
                Progress::Event { kind, transfer_id } => format!(
                    "Olay: {kind} {}",
                    transfer_id.map(|t| t.to_string()).unwrap_or_default()
                ),
                Progress::Reconnecting { attempt, delay_ms } => {
                    format!("Yeniden bağlanılıyor (deneme {}, {} ms)", attempt + 1, delay_ms)
                }
                Progress::ReceiveFailed {
                    transfer_id,
                    code,
                    suggestion,
                } => format!("{transfer_id}: alma başarısız ({code}). {suggestion}"),
                Progress::SendStarted {
                    transfer_id,
                    file_name,
                    recipient,
                } => format!("{transfer_id}: {file_name} → {recipient} hazırlanıyor"),
                Progress::MessagesSynced { new, failed, .. } => format!(
                    "{} yeni mesaj{}",
                    new.len(),
                    if *failed > 0 {
                        format!(", {failed} doğrulanamadı")
                    } else {
                        String::new()
                    }
                ),
                Progress::MessageSent { message_id, .. } => format!("Mesaj gönderildi: {message_id}"),
                Progress::ConversationChanged { .. } => "Konuşma değişti".into(),
                Progress::ReceiptsChanged { .. } => "Teslim/okundu durumu güncellendi".into(),
                Progress::DirectPath { evidence: e } => format!(
                    "Doğrudan yol ({}): {}:{} [{} {}] ↔ {}:{} [{} {}], kanal {} B gönderildi / {} B alındı",
                    e.outcome,
                    e.local_ip,
                    e.local_port,
                    e.local_candidate_type,
                    e.local_scope,
                    e.remote_ip,
                    e.remote_port,
                    e.remote_candidate_type,
                    e.remote_scope,
                    e.channel_bytes_sent,
                    e.channel_bytes_received
                ),
            };
            eprintln!("{s}");
        }
    })
}

/// How long a command waits for another one on the same profile to finish.
const LOCK_PATIENCE: Duration = Duration::from_secs(5);

fn trust_note(t: SenderTrust) -> &'static str {
    match t {
        SenderTrust::Known => "",
        SenderTrust::New => " [parmak izi onaylanmadı]",
        SenderTrust::Changed => " [UYARI: gönderen anahtarı değişti]",
    }
}

fn transfer_line(t: &guide_contracts::TransferView) -> String {
    format!(
        "{}  {:<11}  {:>12} bayt  rota {:?}  bitiş {}",
        t.transfer_id,
        t.state.as_str(),
        t.size_bytes,
        t.route,
        t.expires_at
    )
}

async fn run(cli: Cli) -> Result<(), ClientError> {
    let out = Out { json: cli.json };
    let profile = Profile::open(&cli.profile)?;
    // Held until the process ends. `health` neither signs in nor changes the profile.
    let _lock = match cli.cmd {
        Cmd::Health => None,
        _ => Some(profile.lock_within(LOCK_PATIENCE).await?),
    };
    match cli.cmd {
        Cmd::Init { edge, ca } => {
            let c = Guide::init(&profile, &edge, &ca)?;
            out.emit(
                json!({"profile": profile.name, "dir": profile.dir, "config": c}),
                || {
                    format!(
                        "Profil '{}' kuruldu: {}\nSonraki adım: `guide --profile {} enroll --code <kod> --user <kullanıcı>`",
                        profile.name,
                        profile.dir.display(),
                        profile.name
                    )
                },
            );
            return Ok(());
        }
        Cmd::Csr => {
            let store = os_keystore(&profile.name)?;
            let p = Guide::ensure_tls_csr(&profile, store.as_ref())?;
            out.emit(json!({"csr": p}), || {
                format!(
                    "TLS anahtarı {} içinde üretildi. CSR: {}\nBu CSR'yi kurum CA aracıyla imzalatın (ör. sunucu yöneticisinde `pki:issue-device`),\nsonra: `guide --profile {} import-cert <sertifika.pem>`",
                    store.describe(),
                    p.display(),
                    profile.name
                )
            });
            return Ok(());
        }
        Cmd::ImportCert { cert } => {
            let store = os_keystore(&profile.name)?;
            let fp = Guide::import_cert(&profile, store.as_ref(), &cert)?;
            out.emit(json!({"certFingerprint": fp}), || {
                format!("Sertifika içe alındı. Sertifika parmak izi: {fp}")
            });
            return Ok(());
        }
        _ => {}
    }
    // Validate size before any network or session (1 GB + 1 byte rejected at preparation).
    if let Cmd::Send { file, .. } = &cli.cmd {
        guide_client::spool::check_source(file)?;
    }
    let store: Arc<dyn guide_client::KeyStore> = Arc::from(os_keystore(&profile.name)?);
    let mut g = Guide::open(profile, store)
        .await?
        .with_progress(progress_sink(cli.json));
    if let Some(c) = guide_client::p2p::P2pConfig::from_env() {
        g = g.with_p2p(c);
    }
    match cli.cmd {
        Cmd::Init { .. } | Cmd::Csr | Cmd::ImportCert { .. } => unreachable!(),
        Cmd::Health => {
            let live = g.api.health_live().await?;
            let ready = g.api.health_ready().await;
            let ready_v = ready.as_ref().map(|v| v.clone()).unwrap_or(json!(null));
            out.emit(json!({"live": live, "ready": ready_v}), || {
                format!("Canlı: evet. Hazır: {}", if ready.is_ok() { "evet" } else { "hayır" })
            });
        }
        Cmd::Enroll {
            code,
            user,
            device_name,
            wait,
            timeout,
            reenroll,
        } => {
            let manual = !reenroll && g.profile.cert_path().exists() && !g.enrollment_pending()?;
            let mut result = json!(null);
            if let Some(code) = code {
                let user = user.ok_or_else(|| ClientError::Other("--user gerekli".into()))?;
                let device_name = device_name.unwrap_or_else(|| format!("{}-cihaz", user));
                let pw = read_password("Parola: ")?;
                result = if reenroll {
                    serde_json::to_value(g.reenroll(&code, &user, &pw, &device_name).await?)
                        .map_err(|e| ClientError::Other(e.to_string()))?
                } else if manual {
                    g.enroll(&code, &user, &pw, &device_name).await?
                } else {
                    serde_json::to_value(g.enroll_csr(&code, &user, &pw, &device_name).await?)
                        .map_err(|e| ClientError::Other(e.to_string()))?
                };
                let fp = g.device_fingerprint()?;
                let grouped = guide_client::group_fingerprint(&fp);
                out.emit(json!({"result": result, "deviceFingerprint": fp}), || {
                    format!("Kayıt gönderildi. Cihaz parmak izi:\n\n  {grouped}\n\nYöneticinize bu izi ayrı kanaldan okuyun; onaylayana kadar cihaz bekler.")
                });
            } else if !wait {
                return Err(ClientError::Other("--code ve --user gerekli (ya da --wait)".into()));
            }
            if wait && !manual {
                let state = g
                    .wait_enrollment(Duration::from_secs(3), Duration::from_secs(timeout))
                    .await?;
                let s = format!("{state:?}").to_uppercase();
                out.emit(json!({"enrollment": s}), || match state {
                    guide_contracts::EnrollmentState::Approved => {
                        "Onaylandı; sertifika kuruldu. Sonraki adım: `guide login`".into()
                    }
                    guide_contracts::EnrollmentState::Rejected => "Kayıt yönetici tarafından reddedildi".into(),
                    guide_contracts::EnrollmentState::Pending => "Hâlâ yönetici onayı bekleniyor (zaman aşımı)".into(),
                });
                if state == guide_contracts::EnrollmentState::Rejected {
                    std::process::exit(3);
                }
                if state == guide_contracts::EnrollmentState::Pending {
                    std::process::exit(4);
                }
            }
            let _ = result;
        }
        Cmd::RenewCert => {
            let fp = g.renew_certificate().await?;
            out.emit(json!({"certFingerprint": fp}), || format!("Sertifika yenilendi: {fp}"));
        }
        Cmd::Login { user } => {
            let user = user
                .or(g.config.username.clone())
                .ok_or_else(|| ClientError::Other("--user gerekli".into()))?;
            let pw = read_password("Parola: ")?;
            let me = g.login(&user, &pw).await?;
            out.emit(json!({"me": me}), || {
                format!("Giriş yapıldı: {} ({})", me.display_name, me.username)
            });
        }
        Cmd::Logout => {
            g.logout().await?;
            out.emit(json!({"ok": true}), || "Oturum kapatıldı".into());
        }
        Cmd::Whoami => {
            let me = g.whoami().await?;
            let fp = g.device_fingerprint().ok();
            out.emit(
                json!({"me": me, "deviceFingerprint": fp, "keyStore": g.keystore_name()}),
                || {
                    format!(
                        "Kullanıcı: {} ({})\nCihaz: {} [{}]\nCihaz parmak izi: {}\nAnahtar deposu: {}",
                        me.display_name,
                        me.username,
                        me.device_id.map(|d| d.to_string()).unwrap_or("-".into()),
                        me.device_status.clone().unwrap_or("-".into()),
                        fp.clone().unwrap_or("-".into()),
                        g.keystore_name()
                    )
                },
            );
        }
        Cmd::Directory { q } => {
            let list = g.directory(q.as_deref()).await?;
            out.emit(json!({"directory": list}), || {
                list.iter()
                    .map(|e| {
                        format!(
                            "{}  {} / {}  sürüm {}  iz {}",
                            e.device_id, e.display_name, e.device_name, e.key_version, e.fingerprint
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Cmd::Send {
            to,
            trust,
            trust_new_key,
            file,
        } => {
            let entry = g.resolve_recipient(&to).await?;
            let mut d = TrustDecision {
                accept_new: trust,
                accept_changed: trust_new_key,
            };
            match g.trust_status(&entry)? {
                TrustStatus::New if !d.accept_new => {
                    eprintln!(
                        "Alıcı ilk kez seçildi: {} / {}\nParmak izi: {}",
                        entry.display_name, entry.device_name, entry.fingerprint
                    );
                    d.accept_new = confirm("Bu parmak izini ayrı kanaldan doğruladınız mı?");
                }
                TrustStatus::Changed if !d.accept_changed => {
                    let store = TrustStore::load(&g.profile.trust_path())?;
                    match store.stored_name(entry.device_id, &entry.display_name) {
                        Some(old) => eprintln!(
                            "UYARI: Bu cihazı {old} adıyla onaylamıştınız, şimdi {} adıyla görünüyor.\nParmak izi: {}",
                            entry.display_name, entry.fingerprint
                        ),
                        None => eprintln!("UYARI: Alıcının anahtar parmak izi DEĞİŞTİ: {}", entry.fingerprint),
                    }
                    d.accept_changed = confirm("Parmak izini ayrı kanaldan doğruladınız mı?");
                }
                _ => {}
            }
            let v = g.send_file(&entry, d, &file).await?;
            out.emit(json!({"transfer": v}), || {
                format!("Gönderim kuyruğa alındı: {}", transfer_line(&v))
            });
        }
        Cmd::Inbox => {
            let l = g.incoming().await?;
            let rows: Vec<_> = l
                .iter()
                .map(|t| {
                    let mut v = json!(t.view);
                    v["senderTrust"] = json!(t.sender_trust);
                    v
                })
                .collect();
            out.emit(json!({"transfers": rows}), || {
                if l.is_empty() {
                    return "Gelen aktarım yok".into();
                }
                l.iter()
                    .map(|t| format!("{}{}", transfer_line(&t.view), trust_note(t.sender_trust)))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Cmd::Outbox => {
            let l = g.outbox().await?;
            out.emit(json!({"transfers": l}), || {
                if l.is_empty() {
                    "Giden aktarım yok".into()
                } else {
                    l.iter().map(transfer_line).collect::<Vec<_>>().join("\n")
                }
            });
        }
        Cmd::Receive { id, dir, trust_new_key } => {
            g.whoami().await?;
            let approve = |p: &PendingTrust| vec![(p.entry.device_id, p.entry.fingerprint.clone())];
            // First contact: ask before anything is downloaded. Scripts get the note at the end.
            if !out.json
                && std::io::stdin().is_terminal()
                && let Ok(Some(p)) = g.incoming_trust(id).await
                && p.status == TrustStatus::New
            {
                eprintln!(
                    "Bu gönderenden ilk kez dosya geliyor: {} / {}\nParmak izi: {}",
                    p.entry.display_name, p.entry.device_name, p.entry.fingerprint
                );
                if !confirm("Dosya indirilsin mi?") {
                    println!("Dosya indirilmedi. Sunucuda bekliyor.");
                    return Ok(());
                }
            }
            let o = match g.receive(id, &dir).await {
                Err(ClientError::SenderKeyChanged(p)) => {
                    let fp = p.entry.fingerprint.as_str();
                    let confirmed = match &trust_new_key {
                        Some(given) => given.split_whitespace().collect::<String>() == fp,
                        None => {
                            eprintln!(
                                "UYARI: Gönderenin anahtarı DEĞİŞTİ: {} / {}\n  önceki: {}\n  yeni:   {fp}",
                                p.entry.display_name,
                                p.entry.device_name,
                                p.stored.as_deref().unwrap_or("-"),
                            );
                            confirm("Yeni parmak izini gönderenle ayrı kanaldan doğruladınız mı?")
                        }
                    };
                    if !confirmed {
                        return Err(ClientError::SenderKeyChanged(p));
                    }
                    g.receive_approved(id, &dir, &approve(&p)).await?
                }
                r => r?,
            };
            let unconfirmed = o.sender_trust == Some(SenderTrust::New);
            out.emit(
                json!({"transferId": o.transfer_id, "path": o.path, "receiptSent": o.receipt_sent, "status": o.status, "senderTrust": o.sender_trust, "warning": o.warning}),
                || {
                    let warning = o.warning.map(|w| format!("\nUYARI: {w}")).unwrap_or_default();
                    let note = if unconfirmed {
                        "\nBu gönderenin parmak izi henüz onaylanmadı."
                    } else {
                        ""
                    };
                    format!("{}: {}{note}{warning}", o.status, o.path.display())
                },
            );
        }
        Cmd::Reject { id } => {
            let v = g.reject(id).await?;
            out.emit(json!({"transfer": v}), || format!("Reddedildi: {}", transfer_line(&v)));
        }
        Cmd::Watch { auto_accept, dir } => {
            g.whoami().await?;
            let d = if auto_accept { dir } else { None };
            eprintln!("Çevrimiçi; olaylar dinleniyor (Ctrl+C ile çıkış)");
            g.watch(d.as_deref()).await?;
        }
        Cmd::Status { id } => {
            let v = g.status(id).await?;
            let local = g.journal().ok().and_then(|j| j.get(id).map(|e| e.status_text()));
            out.emit(json!({"transfer": v, "local": local}), || {
                format!(
                    "{}{}",
                    transfer_line(&v),
                    local.map(|s| format!("\nYerel: {s}")).unwrap_or_default()
                )
            });
        }
        Cmd::Cancel { id } => {
            let v = g.cancel(id).await?;
            out.emit(json!({"transfer": v}), || {
                format!("İptal edildi: {}", transfer_line(&v))
            });
        }
        Cmd::Chat { cmd } => {
            if g.config.device_id.is_none() || g.config.user_id.is_none() {
                g.whoami().await?;
            }
            chat(&g, &out, cmd).await?;
        }
        Cmd::Resume => {
            if g.config.device_id.is_none() {
                g.whoami().await?;
            }
            let r = g.resume().await;
            let v: Vec<_> = r
                .iter()
                .map(|(id, r)| match r {
                    Ok(s) => json!({"transferId": id, "ok": true, "status": s}),
                    Err(e) => json!({"transferId": id, "ok": false, "error": e.code(), "suggestion": e.suggestion()}),
                })
                .collect();
            out.emit(json!({"resumed": v}), || {
                if r.is_empty() {
                    return "Yarım kalan iş yok".into();
                }
                r.iter()
                    .map(|(id, r)| match r {
                        Ok(s) => format!("{id}: {s}"),
                        Err(e) => format!("{id}: HATA {e} — {}", e.suggestion()),
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
    }
    Ok(())
}

async fn resolve_conv(g: &Guide, s: &str) -> Result<Uuid, ClientError> {
    if let Ok(id) = s.parse::<Uuid>() {
        return Ok(id);
    }
    let me = g.config.user_id;
    let m: Vec<Uuid> = g
        .conversations()
        .await?
        .into_iter()
        .filter(|c| {
            c.view.conversation_id.to_string().starts_with(s)
                || c.view.title.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(s))
                || (c.view.kind == guide_contracts::ConversationKind::Direct
                    && c.view
                        .members
                        .iter()
                        .any(|m| Some(m.user_id) != me && m.display_name.eq_ignore_ascii_case(s)))
        })
        .map(|c| c.view.conversation_id)
        .collect();
    match m.len() {
        1 => Ok(m[0]),
        0 => Err(ClientError::NotFound(format!("'{s}' konuşması bulunamadı"))),
        _ => Err(ClientError::Other(format!(
            "'{s}' birden çok konuşmayla eşleşti; kimlik verin"
        ))),
    }
}

fn parse_trust(v: &[String]) -> Result<Vec<(Uuid, String)>, ClientError> {
    v.iter()
        .map(|t| {
            let (d, fp) = t
                .split_once('=')
                .ok_or_else(|| ClientError::Other(format!("--trust biçimi <cihaz>=<parmak izi>: {t}")))?;
            Ok((
                d.parse()
                    .map_err(|_| ClientError::Other(format!("geçersiz cihaz kimliği: {d}")))?,
                fp.to_owned(),
            ))
        })
        .collect()
}

fn pending_json(p: &[guide_client::PendingTrust]) -> serde_json::Value {
    json!(p
        .iter()
        .map(|x| json!({"deviceId": x.entry.device_id, "user": x.entry.display_name, "device": x.entry.device_name, "fingerprint": x.entry.fingerprint, "status": format!("{:?}", x.status).to_uppercase(), "previousFingerprint": x.stored, "previousName": x.stored_name, "knownDevicesOfUser": x.known_devices_of_user, "newMember": x.new_member}))
        .collect::<Vec<_>>())
}

async fn chat(g: &Guide, out: &Out, cmd: ChatCmd) -> Result<(), ClientError> {
    let name_of = |v: &guide_contracts::ConversationView| -> String {
        v.title.clone().unwrap_or_else(|| {
            v.members
                .iter()
                .filter(|m| Some(m.user_id) != g.config.user_id)
                .map(|m| m.display_name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        })
    };
    match cmd {
        ChatCmd::List => {
            let _ = g.sync_messages().await;
            let l = g.conversations().await?;
            let failed = g.failed_message_count()?;
            if failed > 0 && !out.json {
                eprintln!("{failed} ileti doğrulanamadı ve gösterilmiyor.");
            }
            out.emit(json!({"failedMessages": failed, "conversations": l.iter().map(|c| json!({"conversation": c.view, "localUnread": c.unread})).collect::<Vec<_>>()}), || {
                if l.is_empty() {
                    return "Konuşma yok. `guide chat new --with <kullanıcı>` ile başlayın.".into();
                }
                l.iter()
                    .map(|c| format!("{}  {:<6}  {}{}", c.view.conversation_id, format!("{:?}", c.view.kind).to_uppercase(), name_of(&c.view), if c.unread > 0 { format!("  ({} okunmamış)", c.unread) } else { String::new() }))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ChatCmd::New { with } => {
            let (uid, _) = g.resolve_user(&with).await?;
            let v = g.create_direct(uid).await?;
            out.emit(json!({"conversation": v}), || {
                format!("Konuşma: {} ({})", v.conversation_id, name_of(&v))
            });
        }
        ChatCmd::Group { title, members } => {
            let mut ids = vec![];
            for m in members.iter().filter(|m| !m.trim().is_empty()) {
                ids.push(g.resolve_user(m.trim()).await?.0);
            }
            let v = g.create_group(&title, ids).await?;
            out.emit(json!({"conversation": v}), || {
                format!("Grup oluşturuldu: {} ({} üye)", v.conversation_id, v.members.len())
            });
        }
        ChatCmd::Send {
            conversation,
            text,
            reply_to,
            file,
            trust,
        } => {
            let conv = resolve_conv(g, &conversation).await?;
            let mut approvals = parse_trust(&trust)?;
            for round in 0..2 {
                let r = match &file {
                    Some(f) => g.share_file_in_conversation(conv, f, &text, &approvals).await,
                    None => g
                        .send_message(conv, &text, reply_to, vec![], &approvals)
                        .await
                        .map(|message| SharedFile {
                            message,
                            missed: vec![],
                        }),
                };
                match r {
                    Ok(SharedFile { message: m, missed }) => {
                        out.emit(json!({"message": m, "missedDevices": missed.iter().map(|d| d.device_id).collect::<Vec<_>>()}), || {
                            let mut s = format!(
                                "Gönderildi: {} ({}/{} cihaza teslim)",
                                m.message_id, m.delivered_devices, m.recipient_devices
                            );
                            if let Some(note) = guide_client::missed_note(&missed) {
                                s = format!("{s}\nUYARI: {note}");
                            }
                            s
                        });
                        return Ok(());
                    }
                    Err(ClientError::TrustRequired(p)) if round == 0 && !out.json && std::io::stdin().is_terminal() => {
                        for x in &p {
                            eprintln!(
                                "{} cihaz: {} / {} [{}]\n  parmak izi: {}{}",
                                match x.status {
                                    TrustStatus::Changed => "UYARI: DEĞİŞMİŞ",
                                    _ if x.new_member => "Gruba yeni katılan kişi,",
                                    _ => "Yeni",
                                },
                                x.entry.display_name,
                                x.entry.device_name,
                                x.entry.device_id,
                                x.entry.fingerprint,
                                x.stored
                                    .as_ref()
                                    .filter(|s| **s != x.entry.fingerprint)
                                    .map(|s| format!("\n  önceki: {s}"))
                                    .or(x.stored_name.as_ref().map(|n| format!("\n  onayladığınız ad: {n}")))
                                    .unwrap_or_default()
                            );
                        }
                        if !confirm("Bu parmak izlerini ayrı kanaldan doğruladınız mı?") {
                            return Err(ClientError::TrustRequired(p));
                        }
                        approvals.extend(p.into_iter().map(|x| (x.entry.device_id, x.entry.fingerprint)));
                    }
                    Err(ClientError::TrustRequired(p)) if out.json => {
                        println!(
                            "{}",
                            json!({"error": {"code": "TRUST_REQUIRED", "devices": pending_json(&p), "suggestion": ClientError::TrustRequired(vec![]).suggestion()}})
                        );
                        std::process::exit(1);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        ChatCmd::Read { conversation } => {
            let conv = resolve_conv(g, &conversation).await?;
            let view = g.conversation(conv).await?;
            g.sync_conversation(conv).await?;
            let msgs = g.conversation_messages(conv)?;
            g.mark_read(conv)?;
            // Best effort: the history is on screen now.
            let _ = g.report_read(conv).await;
            let who = |u: Uuid| {
                view.members
                    .iter()
                    .find(|m| m.user_id == u)
                    .map(|m| m.display_name.clone())
                    .unwrap_or_else(|| "eski üye".into())
            };
            out.emit(json!({"conversation": view, "messages": msgs}), || {
                if msgs.is_empty() {
                    return "Mesaj yok".into();
                }
                msgs.iter()
                    .map(|m| {
                        let trust = trust_note(m.sender_trust);
                        let files = if m.transfer_ids.is_empty() {
                            String::new()
                        } else {
                            format!(
                                "\n    dosya aktarımları: {}",
                                m.transfer_ids
                                    .iter()
                                    .map(|t| t.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        };
                        let reply = m.reply_to.map(|r| format!(" ↪ {r}")).unwrap_or_default();
                        let status = if m.outgoing && m.read_by_all() {
                            "  (okundu)".to_string()
                        } else if m.outgoing && m.read_users > 0 {
                            format!(
                                "  ({}/{} cihaza teslim, {}/{} kişi okudu)",
                                m.delivered_devices, m.recipient_devices, m.read_users, m.recipient_users
                            )
                        } else if m.outgoing {
                            format!("  ({}/{} cihaza teslim)", m.delivered_devices, m.recipient_devices)
                        } else {
                            String::new()
                        };
                        format!(
                            "[{}] {}{}{}: {}{}{}",
                            m.received_at,
                            who(m.sender_user_id),
                            trust,
                            reply,
                            m.text,
                            status,
                            files
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ChatCmd::Members {
            conversation,
            add,
            remove,
        } => {
            let conv = resolve_conv(g, &conversation).await?;
            let v = if add.is_empty() && remove.is_empty() {
                g.conversation(conv).await?
            } else {
                let mut a = vec![];
                for x in add.iter().filter(|x| !x.trim().is_empty()) {
                    a.push(g.resolve_user(x.trim()).await?.0);
                }
                let mut r = vec![];
                for x in remove.iter().filter(|x| !x.trim().is_empty()) {
                    r.push(g.resolve_user(x.trim()).await?.0);
                }
                g.update_members(conv, a, r, None).await?
            };
            out.emit(json!({"conversation": v}), || {
                v.members
                    .iter()
                    .map(|m| format!("{}  {}  {:?}", m.user_id, m.display_name, m.role))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ChatCmd::Leave { conversation } => {
            let conv = resolve_conv(g, &conversation).await?;
            g.leave_conversation(conv).await?;
            out.emit(json!({"left": conv}), || "Konuşmadan ayrıldınız".into());
        }
        ChatCmd::Recover => {
            let r = g.recover_local_store().await?;
            out.emit(
                json!({"kept": r.kept, "skipped": r.skipped, "savedAs": r.saved_as}),
                || match &r.saved_as {
                    None => "Yerel mesaj deposu sağlam. Hiçbir şey değişmedi.".into(),
                    Some(p) => format!(
                        "{} kayıt kurtarıldı, {} kayıt okunamadı. Eski dosya burada duruyor: {}",
                        r.kept,
                        r.skipped,
                        p.display()
                    ),
                },
            );
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let json = cli.json;
    if let Err(e) = run(cli).await {
        if json {
            println!(
                "{}",
                json!({"error": {"code": e.code(), "message": e.to_string(), "suggestion": e.suggestion()}})
            );
        } else {
            eprintln!("Hata: {e}\nÖneri: {}", e.suggestion());
        }
        std::process::exit(1);
    }
}
