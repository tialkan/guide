//! Server-rendered admin panel (A5, ADR 0001). Handlers call `crate::services`, never the JSON
//! handlers. Templates are embedded in the binary under the `panel::` view namespace.
//! The panel never shows file or message contents, file names or raw IP addresses.

pub mod audit;
pub mod devices;
pub mod overview;
pub mod service_keys;
pub mod session;
pub mod settings;
pub mod users;

use laravel::http::{IntoResponse, Redirect, Request, Response};

use laravel::time::{Timestamp, tz::TimeZone};

use crate::http::middleware::panel::SESSION_USER;
use crate::services::support::ApiErr;

/// The administrator of this (already verified) panel session.
pub fn actor(request: &Request) -> laravel::Result<String> {
    request
        .session()?
        .get::<String>(SESSION_USER)
        .ok_or_else(|| laravel::Error::from(std::io::Error::other("no panel session")))
}

pub fn back_ok(request: &Request, to: &str, message: impl Into<String>) -> laravel::Result<Response> {
    request.session()?.flash("flash_ok", message.into());
    Ok(Redirect::to(to).status(303).into_response())
}

pub fn back_err(request: &Request, to: &str, error: &ApiErr) -> laravel::Result<Response> {
    request.session()?.flash("flash_err", message(error.code));
    Ok(Redirect::to(to).status(303).into_response())
}

pub fn back_msg(request: &Request, to: &str, message: &str) -> laravel::Result<Response> {
    request.session()?.flash("flash_err", message.to_string());
    Ok(Redirect::to(to).status(303).into_response())
}

/// Turkish text for service error codes; never echoes input.
pub fn message(code: &str) -> &'static str {
    match code {
        "invalid_credentials" => "Kullanıcı adı veya parola hatalı.",
        "rate_limited" => "Çok fazla deneme. 15 dakika sonra tekrar deneyin.",
        "busy" => "Sunucu şu an yoğun. Birkaç saniye sonra yeniden deneyin.",
        "device_not_allowed" => "Bu tarayıcı sertifikası bu kullanıcıya ait değil.",
        "user_inactive" => "Hesap kilitli veya devre dışı.",
        "address_not_allowed" => "Bu ağdan erişim izni yok.",
        "last_admin" => "Son etkin yönetici kilitlenemez veya yetkisi alınamaz.",
        "last_local_admin" => {
            "Son etkin yerel yönetici kilitlenemez, yetkisi alınamaz veya dizin hesabına dönüştürülemez."
        }
        "username_taken" => "Bu kullanıcı adı kullanılıyor.",
        "invalid_request" => {
            "Kullanıcı adı 3-64 karakter olmalı (harf, rakam, nokta, tire, alt çizgi); görünen ad zorunludur."
        }
        "weak_password" => "Parola en az 10 karakter olmalıdır.",
        "invalid_roles" => "Geçersiz rol seçimi.",
        "invalid_status" => "Geçersiz durum.",
        "fingerprint_required" => "Anahtar parmak izi zorunludur. Çalışanın ekranındaki izi girin.",
        "fingerprint_mismatch" => {
            "Parmak izi eşleşmiyor; cihaz onaylanmadı. Çalışanla ayrı kanaldan yeniden karşılaştırın."
        }
        "invalid_state" => "Kayıt bu işlem için uygun durumda değil.",
        "user_not_eligible" => "Kayıt kodu yalnız etkin ve USER rolündeki kullanıcı için üretilebilir.",
        "version_conflict" => "Ayarlar başka bir oturumda değişti. Sayfayı yeniden yükleyip değişikliği tekrar yapın.",
        "invalid_ttl" => "Aktarım süresi 5 dakika ile 7 gün arasında olmalıdır.",
        "invalid_message_ttl" => "Mesaj süresi 1 ile 365 gün arasında olmalıdır.",
        "invalid_read_receipts" => "Okundu bilgisi Açık ya da Kapalı olmalıdır.",
        "invalid_quota" => "Kota sıfır ya da daha büyük bir sayı olmalı.",
        "invalid_cidr" => "Geçersiz ağ (CIDR) girişi. Örnek: 10.10.0.0/16",
        "p2p_cidr_outside_allowed" => "P2P ağları izinli ağların içinde olmalı (yalnız daraltabilir).",
        "ldap_managed" => {
            "Bu hesap kurum dizininden (LDAP) yönetilir: rolü, adı ve parolası dizinden gelir, burada değiştirilemez."
        }
        "issuing_ca_unavailable" => "Sertifika veren CA yapılandırılmamış; cihaz sertifikası üretilemez.",
        "issuing_ca_expired" => {
            "Sertifika veren CA'nın süresi doldu; yeni cihaz onaylanamaz. Önce CA'yı yenileyin (docs/ops/operations.md)."
        }
        "issuing_ca_incomplete" => {
            "Sertifika veren CA yapılandırması eksik; sertifika ve anahtar birlikte verilmelidir."
        }
        "issuing_ca_unreadable" => "Sertifika veren CA dosyaları okunamadı veya geçersiz.",
        "issuing_ca_key_permissions" => {
            "Sertifika veren CA anahtarını başka hesaplar okuyabiliyor; dosya izni 0600 olmalıdır."
        }
        "not_found" => "Kayıt bulunamadı.",
        _ => "İşlem kaydedilemedi. Lütfen tekrar deneyin.",
    }
}

/// Second step of an action that cannot be undone, as on the settings page: the first POST only
/// shows what will happen (`panel::admin.revoke_confirm`), the POST from that page carries this.
#[laravel::input]
#[derive(Default)]
struct ConfirmForm {
    confirm: Option<String>,
}

fn confirmed(request: &Request) -> laravel::Result<bool> {
    let form: ConfirmForm = request.parse()?;
    Ok(form.confirm.as_deref() == Some("1"))
}

// ---------------------------------------------------------------- tr-TR formatting

pub fn local(ms: i64, seconds: bool) -> String {
    let Ok(ts) = Timestamp::from_millisecond(ms) else {
        return "—".into();
    };
    let zoned = ts.to_zoned_datetime(TimeZone::system());
    zoned
        .strftime(if seconds { "%d.%m.%Y %H:%M:%S" } else { "%d.%m.%Y %H:%M" })
        .to_string()
}

pub fn local_iso(iso: &str, seconds: bool) -> String {
    iso.parse::<Timestamp>()
        .map(|t| local(t.as_millisecond(), seconds))
        .unwrap_or_else(|_| "—".into())
}

pub fn int(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

pub fn decimal(value: f64, places: usize) -> String {
    let text = format!("{value:.places$}");
    let (whole, frac) = text.split_once('.').unwrap_or((&text, ""));
    let whole = int(whole.parse().unwrap_or(0));
    if frac.is_empty() {
        whole
    } else {
        format!("{whole},{frac}")
    }
}

pub fn bytes(n: i64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", int(n))
    } else {
        let places = if unit >= 3 && value < 10.0 { 2 } else { 1 };
        format!("{} {}", decimal(value, places), UNITS[unit])
    }
}

pub fn age(ms: i64) -> String {
    let mins = ms.max(0) / 60_000;
    match mins {
        0 => "1 dk'dan az".into(),
        m if m < 60 => format!("{m} dk"),
        m if m < 1440 => format!("{} sa {} dk", m / 60, m % 60),
        m => format!("{} gün {} sa", m / 1440, (m % 1440) / 60),
    }
}

/// Pseudonymous short form of an identifier (F-16): never the whole reference.
pub fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "••••".into();
    }
    format!(
        "{}…{}",
        chars[..4].iter().collect::<String>(),
        chars[chars.len() - 4..].iter().collect::<String>()
    )
}

pub fn transfer_state(state: &str) -> (&'static str, &'static str) {
    match state {
        "PREPARING" => ("Hazırlanıyor", "info"),
        "NEGOTIATING" => ("Yol aranıyor", "info"),
        "DIRECT" => ("Doğrudan aktarımda", "info"),
        "UPLOADING" => ("Yükleniyor", "info"),
        "QUEUED" => ("Kuyrukta", "info"),
        "DOWNLOADING" => ("Alıcı indiriyor", "info"),
        "DELIVERED" => ("Teslim edildi", "ok"),
        "EXPIRED" => ("Süresi doldu", "err"),
        "CANCELLED" => ("İptal edildi", "mute"),
        "REJECTED" => ("Reddedildi", "warn"),
        "FAILED" => ("Başarısız", "err"),
        _ => ("Bilinmiyor", "mute"),
    }
}

/// Embedded status icon (`partials/icons/<name>.html`) shown next to the state label.
pub fn transfer_icon(state: &str) -> &'static str {
    match state {
        "PREPARING" => "status-preparing",
        "NEGOTIATING" => "status-negotiating",
        "DIRECT" => "status-direct",
        "UPLOADING" => "status-uploading",
        "QUEUED" => "status-queued",
        "DOWNLOADING" => "status-downloading",
        "DELIVERED" => "status-delivered",
        "EXPIRED" => "status-expired",
        "CANCELLED" => "status-cancelled",
        "REJECTED" => "status-rejected",
        "FAILED" => "status-failed",
        _ => "info",
    }
}

pub fn route_icon(route: &str) -> &'static str {
    match route {
        "P2P" => "route-p2p",
        "TCP" => "route-tcp",
        "STORE" => "route-store",
        _ => "",
    }
}

pub fn route_label(route: &str) -> &'static str {
    match route {
        "P2P" => "P2P",
        "TCP" => "TCP",
        "STORE" => "Depola",
        _ => "—",
    }
}
