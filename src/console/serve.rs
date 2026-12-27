use laravel::Application;
use laravel::console::{Console, clap};

use crate::config::guide::{Guide, is_strict};
use crate::services::support::TEST_CLOCK_ENV;
use crate::transfers::cleanup;

/// Serve GUIDE over TLS 1.3 with client-certificate verification (replaces the plain HTTP server).
/// SIGINT or SIGTERM stops accepting, drains open requests, stops the cleanup worker and
/// checkpoints the SQLite WAL.
#[derive(clap::Parser)]
#[command(name = "serve")]
pub struct Serve {
    /// Listen address, instead of GUIDE_LISTEN.
    #[arg(long, value_name = "ADDRESS")]
    listen: Option<String>,
    /// Do not run the cleanup worker in this process (run `guide:cleanup` by hand; tests only).
    #[arg(long)]
    no_cleanup: bool,
}

#[laravel::console::command(long_running, with_ticks)]
impl Serve {
    async fn handle(self, app: &Application, console: &mut Console) -> laravel::Result<u8> {
        let guide = Guide::current();
        if std::env::var_os(TEST_CLOCK_ENV).is_some() {
            if !crate::services::support::test_clock_permitted(cfg!(feature = "test-clock"), is_strict()) {
                console.error(format!(
                    "{TEST_CLOCK_ENV} bu derlemede desteklenmiyor (test-clock özelliği yok veya üretim ortamı)."
                ));
                return Ok(1);
            }
            console.warn(format!(
                "TEST SAATİ ETKİN ({TEST_CLOCK_ENV}). Bu süreç üretimde kullanılamaz."
            ));
        }
        if is_strict() {
            let app = &laravel::config().app;
            if app.debug {
                console.error("APP_DEBUG=true yalnız APP_ENV=local ya da testing ile çalışır: hata sayfası dosya yollarını ve sorguları gösterir. APP_DEBUG=false yapın.");
                return Ok(1);
            }
            if laravel::crypt::Encrypter::from_config(app).is_err() {
                console.error("APP_KEY boş ya da geçersiz; yönetim paneli onsuz açılmaz. Beklenen biçim: base64:<32 rastgele bayt>. APP_PREVIOUS_KEYS doluysa onu da denetleyin.");
                return Ok(1);
            }
        }
        if let Err(error) = guide.cidrs() {
            console.error(error);
            return Ok(1);
        }
        if let Err(error) = crate::services::audit::audit_public_key() {
            console.error(format!("Denetim anahtarı okunamadı: {error}"));
            return Ok(1);
        }
        if is_strict() && guide.audit_key.as_deref().is_none_or(str::is_empty) {
            console.error("Üretimde GUIDE_AUDIT_KEY (veri dizini dışında, ayrı yetkili bir yol) zorunlu.");
            return Ok(1);
        }
        if is_strict()
            && guide.issuing_ca_key.as_deref().is_some_and(|k| {
                let key = std::path::Path::new(k);
                let key = std::fs::canonicalize(key).unwrap_or(key.to_path_buf());
                let data = std::fs::canonicalize(guide.data_dir()).unwrap_or(guide.data_dir());
                key.starts_with(data)
            })
        {
            console.error("GUIDE_ISSUING_CA_KEY edge veri dizininin dışında olmalı (ADR 0005).");
            return Ok(1);
        }
        // Extra migrations are fine: a rollback to the previous package starts on the newer schema.
        let pending = crate::app::pending_migrations().await?;
        if !pending.is_empty() {
            console.error(format!(
                "Veritabanında {} göç eksik ({}). Önce `migrate --force` çalıştırın.",
                pending.len(),
                pending.join(", ")
            ));
            return Ok(1);
        }
        let (cert, key, ca) = guide.tls_paths();
        let config = match crate::edge::load_node_tls(&cert, &key, &ca).await {
            Ok(config) => config,
            Err(error) => {
                console.error(format!(
                    "TLS yapılandırması yüklenemedi ({error}). Önce `pki:init` çalıştırın."
                ));
                return Ok(1);
            }
        };
        if crate::services::backup::finish_restore().await?.is_some() {
            console.warn("Yarıda kalan geri yükleme tamamlandı.");
        }
        cleanup::set_enabled(!self.no_cleanup);
        if self.no_cleanup {
            console.warn("Temizlik işçisi kapalı (--no-cleanup); `guide:cleanup` ile elle çalıştırın.");
        }
        let report = cleanup::reconcile().await.map_err(laravel::Error::from)?;
        console.info(format!(
            "Uzlaştırma: {}",
            serde_json::to_string(&report).unwrap_or_default()
        ));
        match crate::services::ldap::config() {
            Ok(Some(_)) => console.info("LDAP etkin; eşitleme her 15 dakikada bir çalışır."),
            Ok(None) => {}
            Err(code) => {
                console.error(format!(
                    "LDAP yapılandırması geçersiz ({code}). ldaps:// veya StartTLS zorunlu."
                ));
                return Ok(1);
            }
        }
        let ldap_worker = laravel::task::spawn(crate::services::ldap::sync_worker());
        let address = self.listen.unwrap_or_else(|| guide.listen());
        let listener = bind_when_address_appears(&address).await?;
        console.success(format!("GUIDE edge https://{address} (TLS 1.3, mTLS isteğe bağlı)"));
        let shutdown = async {
            shutdown_signal().await;
            crate::signaling::hub().going_away();
        };
        crate::edge::serve(app.clone().into_router(), listener, config, shutdown).await?;
        cleanup::set_enabled(false);
        ldap_worker.abort();
        match cleanup::checkpoint_wal().await {
            Ok(()) => console.info("Kapanış: bağlantılar boşaltıldı, WAL kırpıldı."),
            Err(error) => console.warn(format!("Kapanış: WAL kırpılamadı ({error}).")),
        }
        Ok(0)
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// On boot the configured LAN address (often Wi-Fi) can appear after `network-online.target`;
/// wait up to two minutes for it instead of failing and burning systemd's restart budget.
async fn bind_when_address_appears(address: &str) -> std::io::Result<tokio::net::TcpListener> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        match tokio::net::TcpListener::bind(&address).await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable && std::time::Instant::now() < deadline => {
                tracing::warn!(%address, "dinleme adresi henüz yok; ağ bekleniyor");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            other => return other,
        }
    }
}
