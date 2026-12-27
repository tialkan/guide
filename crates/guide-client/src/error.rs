//! Typed client errors with Turkish action suggestions.

use guide_contracts::ApiError;

pub type Result<T, E = ClientError> = std::result::Result<T, E>;

/// Where a suggestion is shown: CLI text names commands, GUI text names screens/buttons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Cli,
    Gui,
}

/// One device whose fingerprint needs the user's explicit confirmation before a message
/// (or file) is wrapped to it. Approvals are bound to (device id, fingerprint).
#[derive(Debug, Clone)]
pub struct PendingTrust {
    pub entry: guide_contracts::DirectoryEntry,
    pub status: crate::profile::TrustStatus,
    /// Previously confirmed fingerprint when `status == Changed`.
    pub stored: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("edge hatası {status} {code} (istek {request_id})")]
    Api {
        status: u16,
        code: String,
        request_id: String,
        retryable: bool,
        field_errors: Option<serde_json::Map<String, serde_json::Value>>,
    },
    #[error("ağ hatası: {0}")]
    Network(String),
    #[error("yanıt çözümlenemedi: {0}")]
    Decode(String),
    #[error("oturum yok")]
    NotLoggedIn,
    #[error("profil hatası: {0}")]
    Profile(String),
    #[error("korumalı anahtar deposu kullanılamıyor: {0}")]
    KeyStoreUnavailable(String),
    #[error("anahtar deposu hatası: {0}")]
    KeyStore(String),
    #[error("TLS yapılandırma hatası: {0}")]
    Tls(String),
    /// The device certificate (or the issuing CA above it) is past its end: the edge refuses the
    /// connection, and only a new enrollment helps.
    #[error("cihaz sertifikasının süresi doldu")]
    CertExpired,
    #[error("dosya çok büyük: {size} bayt (en çok {max})")]
    TooLarge { size: u64, max: u64 },
    #[error("yetersiz disk alanı: gereken {needed}, boş {free}")]
    NoSpace { needed: u64, free: u64 },
    #[error("alıcı parmak izi değişti: kayıtlı {stored}, dizindeki {current}")]
    FingerprintChanged {
        device_id: uuid::Uuid,
        stored: String,
        current: String,
    },
    #[error("alıcı parmak izi henüz onaylanmadı: {fingerprint}")]
    FingerprintUnconfirmed { device_id: uuid::Uuid, fingerprint: String },
    #[error("{} cihazın parmak izi onay bekliyor", .0.len())]
    TrustRequired(Vec<PendingTrust>),
    /// The sender's key differs from the confirmed one: nothing was downloaded or saved.
    #[error(
        "gönderenin parmak izi değişti: önceki {}, şimdiki {}",
        .0.stored.as_deref().unwrap_or("-"), .0.entry.fingerprint
    )]
    SenderKeyChanged(Box<PendingTrust>),
    /// The enrollment request went out and its answer never arrived: the code may be spent.
    #[error("kayıt isteğinin yanıtı alınamadı: {0}")]
    EnrollmentUnconfirmed(String),
    #[error("bu profil başka bir GUIDE sürecinde açık")]
    ProfileInUse,
    #[error("cihaz yönetici onayı bekliyor")]
    DevicePending { request_id: String },
    #[error("doğrulama hatası: {0}")]
    Crypto(#[from] guide_crypto::CryptoError),
    #[error("geçersiz durum: {0}")]
    State(String),
    #[error("bulunamadı: {0}")]
    NotFound(String),
    #[error("G/Ç hatası: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

impl ClientError {
    pub fn from_api(status: u16, body: &[u8]) -> Self {
        match serde_json::from_slice::<ApiError>(body) {
            Ok(e) if status == 403 && e.code.to_ascii_lowercase().contains("pending") => Self::DevicePending {
                request_id: e.request_id,
            },
            Ok(e) => Self::Api {
                status,
                code: e.code,
                request_id: e.request_id,
                retryable: e.retryable,
                field_errors: e.field_errors,
            },
            Err(_) => Self::Api {
                status,
                code: format!("HTTP_{status}"),
                request_id: String::new(),
                retryable: matches!(status, 429 | 502 | 503 | 504),
                field_errors: None,
            },
        }
    }

    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            Self::DevicePending { .. } => Some(403),
            _ => None,
        }
    }

    /// The edge says this transfer can never be fetched again (e.g. 422 `stored_chunk_corrupt`
    /// with the transfer FAILED, 410 gone, 404). Local partial state must be dropped, no receipt.
    /// Network errors, 5xx, 429, 409 (`lease_lost`, version) and `retryable` replies are not.
    pub fn is_permanent_transfer_error(&self) -> bool {
        match self {
            Self::Api { status, retryable, .. } => !*retryable && matches!(status, 404 | 410 | 422),
            _ => false,
        }
    }

    /// Transient: safe to retry with backoff.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Api { retryable, status, .. } => *retryable || matches!(status, 429 | 503),
            Self::Network(_) => true,
            _ => false,
        }
    }

    /// True for an edge error with this `code` (case-insensitive).
    pub fn is_api_code(&self, want: &str) -> bool {
        matches!(self, Self::Api { code, .. } if code.eq_ignore_ascii_case(want))
    }

    /// Turkish action suggestion for the CLI (`suggestion_for(Surface::Cli)`).
    pub fn suggestion(&self) -> &'static str {
        self.suggestion_for(Surface::Cli)
    }

    /// Turkish action suggestion worded for the given surface. GUI wording never names
    /// CLI commands or flags.
    pub fn suggestion_for(&self, surface: Surface) -> &'static str {
        if surface == Surface::Gui
            && let Some(s) = self.gui_suggestion()
        {
            return s;
        }
        match self {
            Self::Api { status, .. } => match status {
                400 => "İstek geçersiz. İstemci sürümünü güncelleyin ve tekrar deneyin.",
                401 => "Oturum süresi doldu veya geçersiz. `guide login` ile yeniden giriş yapın.",
                403 => "Bu işlem için yetkiniz yok veya cihazınız onaylı değil. Yöneticinize başvurun.",
                404 => "Kayıt bulunamadı veya erişiminiz yok. Kimliği kontrol edin.",
                409 => "Kayıt başka bir işlemle değişti. Durumu yeniden okuyup tekrar deneyin.",
                410 => "Aktarımın süresi doldu. Göndericiden yeni gönderim isteyin.",
                413 => "Dosya izin verilen boyutu (1 GB) aşıyor.",
                422 => "Bütünlük doğrulaması başarısız. Yeni bir gönderim başlatın.",
                429 => "Çok fazla istek. Biraz bekleyip yeniden deneyin.",
                503 => "Edge geçici olarak hizmet veremiyor. Otomatik yeniden denenecek.",
                507 => "Edge kuyruğunda yer yok. Daha sonra deneyin veya yöneticinize bildirin.",
                _ => "Beklenmeyen edge yanıtı. İstek kimliğiyle yöneticinize başvurun.",
            },
            Self::Network(_) => "Edge'e ulaşılamıyor. Ağ bağlantınızı ve edge adresini kontrol edin.",
            Self::NotLoggedIn => "Önce `guide login` ile giriş yapın.",
            Self::Profile(_) => "Profili `guide init --edge <adres> --ca <yol>` ile kurun.",
            Self::KeyStoreUnavailable(_) => KEYSTORE_HELP,
            Self::KeyStore(_) => "Anahtar deposuna erişilemedi. Anahtar Zinciri erişim iznini kontrol edin.",
            Self::Tls(_) => "CA dosyasını ve cihaz sertifikasını kontrol edin (`guide import-cert`).",
            Self::CertExpired => {
                "Cihaz sertifikasının süresi doldu. Yöneticinizden yeni kayıt kodu isteyin ve `guide enroll --reenroll` ile cihazı yeniden kaydedin."
            }
            Self::TooLarge { .. } => "En çok 1.000.000.000 baytlık dosya gönderilebilir.",
            Self::NoSpace { .. } => "Diskte yer açın ve yeniden deneyin.",
            Self::FingerprintChanged { .. } => {
                "Alıcının anahtarı değişti. Parmak izini ayrı kanaldan doğrulayın, sonra `--trust-new-key` ile onaylayın."
            }
            Self::FingerprintUnconfirmed { .. } => {
                "Alıcı ilk kez seçildi. Parmak izini ayrı kanaldan doğrulayıp `--trust` ile onaylayın."
            }
            Self::TrustRequired(_) => {
                "Konuşmada onaylanmamış cihaz var. Parmak izlerini ayrı kanaldan doğrulayıp `guide chat send --trust <cihaz>=<parmak izi>` ile onaylayın."
            }
            Self::SenderKeyChanged(_) => {
                "Dosya kaydedilmedi. Yeni parmak izini gönderenle ayrı kanaldan karşılaştırın, sonra `guide receive <id> --dir <dizin> --trust-new-key <parmak izi>` ile onaylayın."
            }
            Self::EnrollmentUnconfirmed(_) => {
                "Kayıt kodu kullanılmış olabilir. Yöneticinizden yeni kod isteyin ve kaydı yeni kodla yapın. Bu cihaz için onay bekleyen yarım bir kayıt varsa yöneticiniz onu reddetsin."
            }
            Self::ProfileInUse => {
                "Bu profili kullanan masaüstü uygulamasını ya da diğer `guide` komutunu (ör. `guide watch`) kapatıp yeniden deneyin."
            }
            Self::DevicePending { .. } => {
                "Cihazınız yönetici onayı bekliyor. Parmak izini (`guide whoami`) yöneticinize ayrı kanaldan iletin."
            }
            Self::Crypto(_) => "Doğrulama başarısız; dosya yayımlanmadı. Göndericiden yeni gönderim isteyin.",
            Self::State(_) => "Aktarım bu işlem için uygun durumda değil. `guide status <id>` ile kontrol edin.",
            Self::NotFound(_) => "Kimliği kontrol edin.",
            Self::Io(_) => "Dosya izinlerini ve disk durumunu kontrol edin.",
            Self::Decode(_) | Self::Other(_) => "Beklenmeyen hata. Ayrıntıyla birlikte yöneticinize bildirin.",
        }
    }

    fn gui_suggestion(&self) -> Option<&'static str> {
        Some(match self {
            Self::Api { status: 401, .. } | Self::NotLoggedIn => "Oturum süresi doldu. Yeniden giriş yapın.",
            Self::DevicePending { .. } => {
                "Cihazınız yönetici onayı bekliyor. Parmak izini yöneticinize ayrı kanaldan iletin."
            }
            Self::Profile(_) => "Kurulum sihirbazındaki adımları tamamlayın.",
            Self::Tls(_) => "CA dosyasını ve kurumca imzalanmış cihaz sertifikasını kontrol edin.",
            Self::CertExpired => {
                "Cihaz sertifikasının süresi doldu. Yöneticinizden yeni kayıt kodu isteyin ve cihazı yeniden kaydedin."
            }
            Self::KeyStore(_) => "Anahtar deposuna erişilemedi. İşletim sisteminin anahtar deposu iznini kontrol edin.",
            Self::FingerprintChanged { .. } => {
                "Alıcının anahtarı değişti. Parmak izini ayrı kanaldan doğrulayın, sonra yeni anahtarı onaylayın."
            }
            Self::FingerprintUnconfirmed { .. } => {
                "Alıcı ilk kez seçildi. Parmak izini ayrı kanaldan doğrulayıp onay kutusunu işaretleyin."
            }
            Self::TrustRequired(_) => {
                "Konuşmada onaylanmamış cihaz var. Parmak izlerini ayrı kanaldan doğrulayıp onaylayın."
            }
            Self::SenderKeyChanged(_) => {
                "Gönderenin parmak izi değişti, dosya kaydedilmedi. Gelen dosyayı yeniden kabul edip yeni parmak izini onaylayabilirsiniz."
            }
            Self::ProfileInUse => {
                "Bu profili kullanan diğer GUIDE penceresini ya da komut satırı aracını kapatın; uygulama kendiliğinden devam eder."
            }
            Self::State(_) => "Aktarım bu işlem için uygun durumda değil. Listeyi yenileyin.",
            _ => return None,
        })
    }

    pub fn code(&self) -> String {
        match self {
            Self::Api { code, .. } => code.clone(),
            Self::Network(_) => "NETWORK".into(),
            Self::NotLoggedIn => "NOT_LOGGED_IN".into(),
            Self::Profile(_) => "PROFILE".into(),
            Self::KeyStoreUnavailable(_) => "KEYSTORE_UNAVAILABLE".into(),
            Self::KeyStore(_) => "KEYSTORE".into(),
            Self::Tls(_) => "TLS".into(),
            Self::CertExpired => "CERT_EXPIRED".into(),
            Self::TooLarge { .. } => "TOO_LARGE".into(),
            Self::NoSpace { .. } => "NO_SPACE".into(),
            Self::FingerprintChanged { .. } => "FINGERPRINT_CHANGED".into(),
            Self::FingerprintUnconfirmed { .. } => "FINGERPRINT_UNCONFIRMED".into(),
            Self::TrustRequired(_) => "TRUST_REQUIRED".into(),
            Self::SenderKeyChanged(_) => "SENDER_KEY_CHANGED".into(),
            Self::EnrollmentUnconfirmed(_) => "ENROLLMENT_UNCONFIRMED".into(),
            Self::ProfileInUse => "PROFILE_IN_USE".into(),
            Self::DevicePending { .. } => "DEVICE_PENDING".into(),
            Self::Crypto(_) => "VERIFY_FAILED".into(),
            Self::State(_) => "STATE".into(),
            Self::NotFound(_) => "NOT_FOUND".into(),
            Self::Io(_) => "IO".into(),
            Self::Decode(_) => "DECODE".into(),
            Self::Other(_) => "OTHER".into(),
        }
    }
}

pub const KEYSTORE_HELP: &str = "Özel anahtarlar yalnız işletim sisteminin korumalı deposunda saklanır; açık metin dosyaya düşülmez.\n\
 - macOS: oturum Anahtar Zinciri (login keychain) açık olmalı. `security unlock-keychain` ile açın.\n\
 - Linux: Secret Service gerekli (GNOME Anahtarlığı veya KWallet). Kurulum: `sudo apt install gnome-keyring libsecret-tools`\n\
   (veya dağıtımınızın paketi); masaüstü oturumunda anahtarlığın açık olduğundan emin olun. Başsız sunucuda\n\
   `dbus-run-session -- sh -c 'echo -n PAROLA | gnome-keyring-daemon --unlock'` ile başlatın.\n\
 - Windows: Kimlik Bilgisi Yöneticisi (Credential Manager) kullanılır; kullanıcı oturumunda çalıştırın.";

impl From<reqwest::Error> for ClientError {
    fn from(e: reqwest::Error) -> Self {
        // Never include the URL (may carry ids) beyond what reqwest prints without query.
        Self::Network(e.without_url().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_pending_is_typed_and_surfaces_differ() {
        let e = ClientError::from_api(403, br#"{"code":"device_pending","requestId":"r","retryable":false}"#);
        assert!(matches!(e, ClientError::DevicePending { .. }));
        assert_eq!(e.status(), Some(403));
        assert_eq!(e.code(), "DEVICE_PENDING");
        assert!(e.suggestion_for(Surface::Cli).contains("guide whoami"));
        assert!(!e.suggestion_for(Surface::Gui).contains("guide"));
        let other = ClientError::from_api(403, br#"{"code":"forbidden","requestId":"r","retryable":false}"#);
        assert!(matches!(other, ClientError::Api { .. }));
        let c = ClientError::from_api(
            409,
            br#"{"code":"CONVERSATION_VERSION","requestId":"r","retryable":false}"#,
        );
        assert!(c.is_api_code("conversation_version"));
    }

    #[test]
    fn permanent_transfer_errors_drop_local_state_transient_keep_it() {
        let api = |st: u16, code: &str, retry: bool| {
            ClientError::from_api(
                st,
                format!(r#"{{"code":"{code}","requestId":"r","retryable":{retry}}}"#).as_bytes(),
            )
        };
        assert!(api(422, "stored_chunk_corrupt", false).is_permanent_transfer_error());
        assert!(api(410, "gone", false).is_permanent_transfer_error());
        assert!(api(404, "not_found", false).is_permanent_transfer_error());
        assert!(!api(409, "lease_lost", false).is_permanent_transfer_error());
        assert!(!api(503, "unavailable", true).is_permanent_transfer_error());
        assert!(!api(500, "internal", false).is_permanent_transfer_error());
        assert!(!api(429, "rate_limited", true).is_permanent_transfer_error());
        assert!(!api(422, "x", true).is_permanent_transfer_error());
        assert!(!ClientError::Network("reset".into()).is_permanent_transfer_error());
    }
}
