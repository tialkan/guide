//! UI-free logic: Turkish labels, tr-TR formatting, validation and error wording.
//! Everything here is unit-tested; the egui code only calls into it.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use guide_client::journal::{JournalEntry, Stage};
use guide_client::localstore::{OutgoingStatus, ReceiptCheck, SenderTrust, StoredMessage};
use guide_client::{ClientError, PendingTrust, TrustStatus};
use guide_contracts::{Route, TransferState};

/// Hard limit enforced by the client before any network call (decimal 1 GB).
pub const MAX_FILE_BYTES: u64 = 1_000_000_000;

/// Colour family for a status; text is always shown next to the colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Ok,
    Warn,
    Err,
    Muted,
}

// ------------------------------------------------------------------ text

/// Turkish-aware upper case (i→İ, ı→I). `str::to_uppercase` maps i→I.
pub fn tr_upper(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            'i' => vec!['İ'],
            'ı' => vec!['I'],
            c => c.to_uppercase().collect(),
        })
        .collect()
}

/// Key for searching names: case does not matter, and İ, I, ı and i are one letter, so that
/// "ışıl", "IŞIL" and "İşıl" find each other. Marks of decomposed letters are dropped.
pub fn search_fold(s: &str) -> String {
    s.trim()
        .chars()
        .filter(|c| !('\u{300}'..='\u{36f}').contains(c))
        .flat_map(|c| match c {
            'İ' | 'I' | 'ı' => 'i'.to_lowercase(),
            c => c.to_lowercase(),
        })
        .collect()
}

/// Integer with dot thousands separators: 1.000.000.000
pub fn group_int(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('.');
        }
        out.push(ch);
    }
    out
}

/// One decimal with comma: 1,5
fn dec1(v: f64) -> String {
    let r = (v * 10.0).round() / 10.0;
    let whole = r.trunc() as u64;
    let frac = ((r - r.trunc()) * 10.0).round() as u64;
    format!("{},{}", group_int(whole), frac)
}

/// Size in decimal units (the 1 GB limit is decimal), tr-TR: "512 bayt", "1,5 MB", "1,0 GB".
pub fn format_bytes(n: u64) -> String {
    const K: f64 = 1000.0;
    let f = n as f64;
    if n < 1000 {
        format!("{n} bayt")
    } else if f < K * K {
        format!("{} kB", dec1(f / K))
    } else if f < K * K * K {
        format!("{} MB", dec1(f / (K * K)))
    } else {
        format!("{} GB", dec1(f / (K * K * K)))
    }
}

/// Rate in bytes/second → "12,3 MB/sn".
pub fn format_rate(bps: f64) -> String {
    if !bps.is_finite() || bps <= 0.0 {
        return "—".into();
    }
    format!("{}/sn", format_bytes(bps as u64))
}

/// "45 sn", "3 dk 05 sn", "1 sa 02 dk".
pub fn format_duration(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s} sn")
    } else if s < 3600 {
        format!("{} dk {:02} sn", s / 60, s % 60)
    } else {
        format!("{} sa {:02} dk", s / 3600, (s % 3600) / 60)
    }
}

/// Percentage with comma: "%42,5" (Turkish puts the sign first).
pub fn format_percent(done: u64, total: u64) -> String {
    if total == 0 {
        return "%100".into();
    }
    let p = done as f64 * 100.0 / total as f64;
    format!("%{}", dec1(p.min(100.0)))
}

/// RFC 3339 → "16.12.2026 14:05" in the given local offset.
pub fn format_datetime(rfc3339: &str, offset: time::UtcOffset) -> String {
    use time::format_description::well_known::Rfc3339;
    match time::OffsetDateTime::parse(rfc3339, &Rfc3339) {
        Ok(t) => {
            let t = t.to_offset(offset);
            format!(
                "{:02}.{:02}.{} {:02}:{:02}",
                t.day(),
                u8::from(t.month()),
                t.year(),
                t.hour(),
                t.minute()
            )
        }
        Err(_) => rfc3339.to_owned(),
    }
}

/// Fingerprint split into groups of 4 for reading aloud / comparing.
pub fn group_fingerprint(fp: &str) -> String {
    fp.chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------------ states

/// Sender/receiver neutral label for an edge state. "Teslim edildi" only for DELIVERED,
/// which the edge sets after it accepted the recipient's signed receipt.
pub fn state_label(s: TransferState) -> (&'static str, Tone) {
    match s {
        TransferState::Preparing => ("Hazırlanıyor", Tone::Info),
        TransferState::Negotiating => ("Bağlantı kuruluyor", Tone::Info),
        TransferState::Direct => ("Doğrudan aktarılıyor", Tone::Info),
        TransferState::Uploading => ("Yükleniyor", Tone::Info),
        TransferState::Queued => ("Kuyrukta, alıcı bekleniyor", Tone::Warn),
        TransferState::Downloading => ("Alıcı indiriyor", Tone::Info),
        TransferState::Delivered => ("Teslim edildi", Tone::Ok),
        TransferState::Expired => ("Süresi doldu", Tone::Err),
        TransferState::Cancelled => ("İptal edildi", Tone::Muted),
        TransferState::Rejected => ("Alıcı reddetti", Tone::Err),
        TransferState::Failed => ("Başarısız", Tone::Err),
    }
}

/// State of an outgoing transfer. "Teslim edildi" alone needs the recipient's signature, checked on
/// this device; until then it is only what the edge says.
pub fn sent_label(s: TransferState, receipt: Option<ReceiptCheck>) -> (&'static str, Tone) {
    match (s, receipt) {
        (TransferState::Delivered, None) => ("Teslim edildi (makbuz bu cihazda doğrulanmadı)", Tone::Info),
        (TransferState::Delivered, Some(ReceiptCheck::Invalid)) => {
            ("Sunucu teslim edildi diyor, makbuz doğrulanamadı", Tone::Err)
        }
        _ => state_label(s),
    }
}

/// Stage group shown separately: hazırlama / aktarım / kuyruk / teslim.
pub fn phase_label(s: TransferState) -> &'static str {
    match s {
        TransferState::Preparing => "Hazırlama",
        TransferState::Negotiating | TransferState::Direct | TransferState::Uploading => "Aktarım",
        TransferState::Queued | TransferState::Downloading => "Kuyruk",
        TransferState::Delivered => "Teslim",
        _ => "Sonlandı",
    }
}

pub fn route_label(r: Route) -> &'static str {
    match r {
        Route::None => "Belirlenmedi",
        Route::P2p => "Doğrudan (cihazdan cihaza)",
        Route::Tcp => "Kurum sunucusu üzerinden",
        Route::Store => "Kurum sunucusunda bekletilerek",
    }
}

#[cfg(test)]
mod route_tests {
    #[test]
    fn fallback_reasons_have_labels() {
        assert!(super::fallback_label("CONNECT_FAILED").is_some());
        assert!(super::fallback_label("PROGRESS_TIMEOUT").is_some());
        assert!(super::fallback_label("DIRECT_READY").is_none());
        assert_eq!(
            super::route_label(guide_contracts::Route::P2p),
            "Doğrudan (cihazdan cihaza)"
        );
        assert_eq!(
            super::route_label(guide_contracts::Route::Tcp),
            "Kurum sunucusu üzerinden"
        );
    }
}

/// Why the transfer left the direct path (route reason code from the edge or the client).
pub fn fallback_label(code: &str) -> Option<&'static str> {
    Some(match code {
        "CONNECT_FAILED" => "doğrudan bağlantı kurulamadı veya yerel ağ doğrulanamadı",
        "PROGRESS_TIMEOUT" => "doğrudan yolda 15 sn ilerleme olmadı",
        "RECIPIENT_OFFLINE" => "alıcı çevrimdışı",
        _ => return None,
    })
}

/// Receiver-side journal label. PUBLISHED without receipt is its own state.
pub fn journal_label(e: &JournalEntry) -> (&'static str, Tone) {
    let tone = match e.stage {
        Stage::Downloading | Stage::Verified => Tone::Info,
        Stage::Published => Tone::Warn,
        Stage::ReceiptSent => Tone::Ok,
    };
    (e.status_text(), tone)
}

/// The published file of a journal entry. Before that, `final_path` may name a copy in progress.
pub fn received_file(e: &JournalEntry) -> Option<&Path> {
    match e.stage {
        Stage::Published | Stage::ReceiptSent => e.final_path.as_deref(),
        Stage::Downloading | Stage::Verified => None,
    }
}

/// Show a received file in the file manager. Only its folder is opened, never the file: a sender
/// chose its name and contents. The path is one argument, no shell reads it.
pub fn reveal_command(file: &Path) -> Command {
    let mut c = Command::new(if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else if cfg!(windows) {
        "explorer.exe"
    } else {
        "xdg-open"
    });
    if cfg!(target_os = "macos") {
        c.arg("-R").arg(file);
    } else {
        c.arg(file.parent().unwrap_or(file));
    }
    c
}

/// Status of the own device in the settings.
pub fn device_status_label(s: &str) -> &'static str {
    match s {
        "PENDING" => "Onay bekliyor",
        "ACTIVE" => "Etkin",
        "REVOKED" => "İptal edildi",
        _ => "Bilinmiyor",
    }
}

/// Note next to a received message whose sender's clock is off by more than five minutes.
pub fn clock_note(m: &StoredMessage) -> Option<String> {
    use time::format_description::well_known::Rfc3339;
    if m.outgoing {
        return None;
    }
    let at = |s| time::OffsetDateTime::parse(s, &Rfc3339).ok();
    let ahead = (at(&m.sent_at)? - at(&m.received_at)?).whole_seconds();
    let secs = ahead.unsigned_abs();
    if secs <= 5 * 60 {
        return None;
    }
    let span = match secs {
        86_400.. => format!("{} gün", secs / 86_400),
        3_600.. => format!("{} saat", secs / 3_600),
        _ => format!("{} dakika", secs / 60),
    };
    let side = if ahead > 0 { "ileride" } else { "geride" };
    Some(format!("Gönderenin saati {span} {side}."))
}

/// Notice about messages that are not shown. `None` when there are none.
pub fn hidden_messages_note(failed: usize, newer: usize) -> Option<String> {
    let mut parts = vec![];
    if failed > 0 {
        parts.push(format!(
            "{failed} mesaj doğrulanamadığı için gösterilmiyor. Gönderenden yeniden göndermesini isteyin."
        ));
    }
    if newer > 0 {
        parts.push(format!(
            "{newer} mesaj daha yeni bir GUIDE sürümüyle yazılmış. Okumak için uygulamayı güncelleyin."
        ));
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

// ------------------------------------------------------------------ device trust

/// Badge for the sender of a file or message.
pub fn sender_badge(t: SenderTrust) -> (&'static str, Tone) {
    match t {
        SenderTrust::Known => ("Doğrulanmış gönderen", Tone::Ok),
        SenderTrust::New => ("Gönderen onaylanmadı", Tone::Warn),
        SenderTrust::Changed => ("Gönderen anahtarı değişti", Tone::Err),
    }
}

/// Why a device needs a look before something is sent to it or taken from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustCase {
    /// No device of this person has been confirmed yet.
    FirstMeeting,
    /// The person is known by other devices.
    AdditionalDevice,
    /// The person joined the group since the user last approved its members.
    NewGroupMember,
    /// Another key than the confirmed one.
    KeyChanged,
    /// The confirmed key, now listed for another person.
    OwnerChanged,
}

impl TrustCase {
    pub fn of(p: &PendingTrust) -> Self {
        match p.status {
            TrustStatus::Changed if p.stored.as_ref() == Some(&p.entry.fingerprint) => Self::OwnerChanged,
            TrustStatus::Changed => Self::KeyChanged,
            _ if p.new_member => Self::NewGroupMember,
            _ if p.known_devices_of_user > 0 => Self::AdditionalDevice,
            _ => Self::FirstMeeting,
        }
    }
    /// Something the user once confirmed no longer holds: stopping is the safe answer.
    pub fn alarming(self) -> bool {
        matches!(self, Self::KeyChanged | Self::OwnerChanged)
    }
    pub fn badge(self) -> (&'static str, Tone) {
        match self {
            Self::FirstMeeting => ("İlk tanışma", Tone::Info),
            Self::AdditionalDevice => ("Yeni cihaz", Tone::Warn),
            Self::NewGroupMember => ("Yeni üye", Tone::Warn),
            Self::KeyChanged => ("Parmak izi değişti", Tone::Err),
            Self::OwnerChanged => ("Cihazın sahibi değişti", Tone::Err),
        }
    }
}

/// What the user is told about the device; `own`: it is listed under the user's own account.
pub fn trust_text(p: &PendingTrust, own: bool) -> String {
    let name = &p.entry.display_name;
    match TrustCase::of(p) {
        TrustCase::FirstMeeting | TrustCase::AdditionalDevice if own => {
            "Bu cihaz sizin hesabınıza kayıtlı. Siz eklediyseniz parmak izini o cihazın ekranıyla karşılaştırın. Eklemediyseniz onaylamayın ve yöneticinize haber verin.".into()
        }
        TrustCase::FirstMeeting => format!(
            "{name} ile bu cihazda ilk kez karşılaşıyorsunuz. Onu arayın ya da yanına gidin, parmak izini birlikte karşılaştırın."
        ),
        TrustCase::AdditionalDevice => format!(
            "{name} yeni bir cihaz kullanıyor. Önceki cihazını onaylamıştınız. Yeni cihazın onun olduğunu kendisine sorun ve parmak izini karşılaştırın."
        ),
        TrustCase::NewGroupMember => format!(
            "{name} son onayınızdan sonra gruba katıldı. Onaylarsanız bundan sonra yazdıklarınızı o da okur. Gruba kimin eklediğini bilmiyorsanız önce sorun."
        ),
        TrustCase::KeyChanged => format!(
            "Bu cihazın parmak izi daha önce onayladığınızdan farklı. Cihaz yeniden kurulmuş olabilir, ama {name} yerine başkası da geçmiş olabilir. Kendisiyle konuşup yeni izi karşılaştırmadan devam etmeyin."
        ),
        TrustCase::OwnerChanged => format!(
            "Bu cihazı daha önce {} onaylamıştınız. Şimdi {name} adına kayıtlı görünüyor. Yöneticinize sormadan devam etmeyin.",
            p.stored_name
                .as_ref()
                .map_or("başka bir kişi adına".into(), |n| format!("{n} adına"))
        ),
    }
}

/// What the Outgoing list offers for a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutAction {
    /// Active: can be cancelled. After a local error too: the client goes on with it by itself once
    /// it can, so a second send of the file now could reach the recipient twice.
    Cancel,
    /// Local transient error while still resumable: continue upload from spool.
    Resume,
    /// Terminal failure: start a new send of the same file.
    Resend,
    None,
}

pub fn out_action(state: TransferState, local_error_retryable: Option<bool>) -> OutAction {
    if state.is_terminal() {
        return match state {
            TransferState::Delivered | TransferState::Cancelled => OutAction::None,
            _ => OutAction::Resend,
        };
    }
    match local_error_retryable {
        Some(true) => OutAction::Resume,
        Some(false) | None => OutAction::Cancel,
    }
}

// ------------------------------------------------------------------ validation

/// Same check for picker and drag-and-drop: regular file, ≤ 1.000.000.000 bytes.
/// Delegates to the client's own pre-network check.
pub fn validate_source(path: &Path) -> Result<u64, String> {
    match guide_client::spool::check_source(path) {
        Ok(n) => Ok(n),
        Err(ClientError::TooLarge { size, max }) => Err(format!(
            "Dosya çok büyük: {} bayt. En çok {} bayt (1 GB) gönderilebilir.",
            group_int(size),
            group_int(max)
        )),
        Err(ClientError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Err("Dosya bulunamadı.".into()),
        Err(ClientError::Io(_)) => Err("Dosya okunamadı. İzinleri kontrol edin.".into()),
        Err(_) => Err("Yalnız normal dosya gönderilebilir (klasör veya özel dosya değil).".into()),
    }
}

/// Wizard field checks before any network call.
pub fn validate_edge_url(s: &str) -> Result<(), &'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Err("Kurum adresini girin.");
    }
    if !s.starts_with("https://") {
        return Err("Adres https:// ile başlamalı.");
    }
    if s.len() <= "https://".len() {
        return Err("Adreste sunucu adı yok.");
    }
    Ok(())
}

pub fn validate_enroll(code: &str, user: &str, pass: &str) -> Result<(), &'static str> {
    if code.trim().is_empty() {
        return Err("Kayıt kodunu girin.");
    }
    if user.trim().is_empty() {
        return Err("Kullanıcı adını girin.");
    }
    if pass.is_empty() {
        return Err("Parolayı girin.");
    }
    Ok(())
}

// ------------------------------------------------------------------ errors

/// Error ready for the UI thread (ClientError is not Clone).
#[derive(Debug, Clone)]
pub struct UiError {
    pub code: String,
    /// Technical text (may carry edge codes): for logs, not for the screen when there is a suggestion.
    pub detail: String,
    pub suggestion: String,
    /// Second line, only when the suggestion tells the user to pass a detail to the administrator.
    pub note: String,
    pub retryable: bool,
    pub status: Option<u16>,
}

impl UiError {
    pub fn msg(detail: impl Into<String>) -> Self {
        Self {
            code: "OTHER".into(),
            detail: detail.into(),
            suggestion: String::new(),
            note: String::new(),
            retryable: false,
            status: None,
        }
    }
    /// Main line on screen: the next step; a message without one is shown as it is.
    pub fn text(&self) -> &str {
        if self.suggestion.is_empty() {
            &self.detail
        } else {
            &self.suggestion
        }
    }
    /// Device still waiting for administrator approval (edge: 403 `device_pending`).
    pub fn is_device_pending(&self) -> bool {
        self.status == Some(403) && self.code.to_ascii_lowercase().contains("pending")
    }
}

impl From<&ClientError> for UiError {
    fn from(e: &ClientError) -> Self {
        Self {
            code: e.code(),
            detail: e.to_string(),
            suggestion: gui_suggestion(e),
            note: match e {
                ClientError::Api { status, request_id, .. } if *status >= 500 && !request_id.is_empty() => {
                    format!("İstek kimliği: {request_id}")
                }
                ClientError::Decode(_) | ClientError::Other(_) => e.to_string(),
                _ => String::new(),
            },
            retryable: e.is_retryable(),
            status: e.status(),
        }
    }
}

/// GUI wording: never names CLI commands (`ClientError::suggestion_for(Surface::Gui)`).
pub fn gui_suggestion(e: &ClientError) -> String {
    e.suggestion_for(guide_client::Surface::Gui).to_owned()
}

/// "N/M cihaza teslim" for an outgoing message (the sender's own device counts as a recipient).
pub fn delivery_label(delivered: u64, total: u64) -> (String, Tone) {
    let t = if total > 0 && delivered >= total {
        Tone::Ok
    } else if delivered > 0 {
        Tone::Info
    } else {
        Tone::Muted
    };
    (
        format!("{}/{} cihaza teslim", group_int(delivered), group_int(total)),
        t,
    )
}

/// Clock time only for today, otherwise date and time (tr-TR).
pub fn format_message_time(rfc3339: &str, offset: time::UtcOffset, now: time::OffsetDateTime) -> String {
    match time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339) {
        Ok(t) => {
            let (t, n) = (t.to_offset(offset), now.to_offset(offset));
            if t.date() == n.date() {
                format!("{:02}:{:02}", t.hour(), t.minute())
            } else {
                format_datetime(rfc3339, offset)
            }
        }
        Err(_) => "—".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_received_file_is_shown_but_never_opened() {
        let dir = std::env::temp_dir();
        let file = dir.join("fatura; rm -rf $HOME.command");
        let c = reveal_command(&file);
        let args: Vec<_> = c.get_args().collect();
        if cfg!(target_os = "macos") {
            assert_eq!(args, ["-R".as_ref(), file.as_os_str()]);
        } else {
            assert_eq!(args, [file.parent().unwrap().as_os_str()]);
        }
    }

    #[test]
    fn upper_is_turkish() {
        assert_eq!(tr_upper("giriş"), "GİRİŞ");
        assert_eq!(tr_upper("ayarlar ılık"), "AYARLAR ILIK");
        assert_eq!(tr_upper("Gönder"), "GÖNDER");
    }

    #[test]
    fn bytes_tr() {
        assert_eq!(format_bytes(0), "0 bayt");
        assert_eq!(format_bytes(999), "999 bayt");
        assert_eq!(format_bytes(1_500), "1,5 kB");
        assert_eq!(format_bytes(1_048_576), "1,0 MB");
        assert_eq!(format_bytes(1_000_000_000), "1,0 GB");
        assert_eq!(format_bytes(12_345_678_901), "12,3 GB");
        assert_eq!(group_int(1_000_000_001), "1.000.000.001");
        assert_eq!(group_int(999), "999");
        assert_eq!(format_rate(2_500_000.0), "2,5 MB/sn");
        assert_eq!(format_rate(0.0), "—");
        assert_eq!(format_percent(1, 3), "%33,3");
        assert_eq!(format_percent(0, 0), "%100");
    }

    #[test]
    fn duration_and_date() {
        assert_eq!(format_duration(Duration::from_secs(45)), "45 sn");
        assert_eq!(format_duration(Duration::from_secs(185)), "3 dk 05 sn");
        assert_eq!(format_duration(Duration::from_secs(3720)), "1 sa 02 dk");
        let tr = time::UtcOffset::from_hms(3, 0, 0).unwrap();
        assert_eq!(format_datetime("2026-12-16T11:05:00Z", tr), "16.12.2026 14:05");
        assert_eq!(format_datetime("bozuk", tr), "bozuk");
    }

    #[test]
    fn delivered_only_for_delivered() {
        use TransferState::*;
        for s in [
            Preparing,
            Negotiating,
            Direct,
            Uploading,
            Queued,
            Downloading,
            Expired,
            Cancelled,
            Rejected,
            Failed,
        ] {
            assert_ne!(state_label(s).0, "Teslim edildi", "{s:?}");
        }
        assert_eq!(state_label(Delivered), ("Teslim edildi", Tone::Ok));
        assert_eq!(phase_label(Preparing), "Hazırlama");
        assert_eq!(phase_label(Uploading), "Aktarım");
        assert_eq!(phase_label(Queued), "Kuyruk");
        assert_eq!(phase_label(Delivered), "Teslim");
    }

    fn pending(status: TrustStatus, stored: Option<&str>, known: usize, new_member: bool) -> PendingTrust {
        PendingTrust {
            entry: guide_contracts::DirectoryEntry {
                user_id: uuid::Uuid::nil(),
                display_name: "Ayşe".into(),
                device_id: uuid::Uuid::nil(),
                device_name: "Mac".into(),
                key_version: 1,
                sign_public_key: String::new(),
                wrap_public_key: String::new(),
                fingerprint: "yeni".into(),
            },
            status,
            stored: stored.map(Into::into),
            stored_name: None,
            known_devices_of_user: known,
            new_member,
        }
    }

    #[test]
    fn every_trust_question_and_an_unchecked_receipt_read_differently() {
        let cases = [
            pending(TrustStatus::New, None, 0, false),
            pending(TrustStatus::New, None, 2, false),
            pending(TrustStatus::Known, Some("yeni"), 0, true),
            pending(TrustStatus::Changed, Some("eski"), 1, false),
            pending(TrustStatus::Changed, Some("yeni"), 1, false),
        ];
        let mut texts: Vec<String> = cases.iter().map(|p| trust_text(p, false)).collect();
        let mut badges: Vec<&str> = cases.iter().map(|p| TrustCase::of(p).badge().0).collect();
        let unchecked = sent_label(TransferState::Delivered, None);
        texts.push(unchecked.0.into());
        badges.push(unchecked.0);
        for list in [texts, badges.into_iter().map(String::from).collect()] {
            let distinct: std::collections::BTreeSet<_> = list.iter().collect();
            assert_eq!(distinct.len(), list.len(), "{list:?}");
        }
        let alarming: Vec<bool> = cases.iter().map(|p| TrustCase::of(p).alarming()).collect();
        assert_eq!(alarming, [false, false, false, true, true]);
        assert!(trust_text(&cases[1], true).contains("sizin hesabınıza"));
        assert!(!trust_text(&cases[3], true).contains("sizin hesabınıza"));
        let mut renamed = pending(TrustStatus::Changed, Some("yeni"), 0, false);
        renamed.stored_name = Some("Mehmet".into());
        assert!(trust_text(&renamed, false).contains("Mehmet adına"));
    }

    #[test]
    fn delivered_needs_a_checked_receipt() {
        use TransferState::Delivered;
        assert_eq!(
            sent_label(Delivered, Some(ReceiptCheck::Verified)),
            ("Teslim edildi", Tone::Ok)
        );
        for r in [None, Some(ReceiptCheck::Invalid)] {
            assert_ne!(sent_label(Delivered, r).0, "Teslim edildi");
            assert_ne!(sent_label(Delivered, r).1, Tone::Ok);
        }
        assert_eq!(
            sent_label(TransferState::Queued, None),
            state_label(TransferState::Queued)
        );
    }

    #[test]
    fn search_treats_the_four_i_as_one() {
        for s in ["ışıl", "IŞIL", "İŞİL", "işil", " Işıl ", "I\u{307}şil"] {
            assert_eq!(search_fold(s), "işil", "{s}");
        }
        assert_ne!(search_fold("isil"), search_fold("ışıl"), "ş is not s");
    }

    #[test]
    fn hidden_messages_and_device_status_in_plain_words() {
        assert_eq!(hidden_messages_note(0, 0), None);
        assert!(
            hidden_messages_note(3, 0)
                .unwrap()
                .starts_with("3 mesaj doğrulanamadığı")
        );
        assert!(hidden_messages_note(0, 1).unwrap().contains("güncelleyin"));
        assert_eq!(device_status_label("ACTIVE"), "Etkin");
        assert_eq!(device_status_label("X"), "Bilinmiyor");
    }

    #[test]
    fn journal_receipt_pending_is_separate() {
        let mut e = JournalEntry {
            transfer_id: uuid::Uuid::nil(),
            dest_dir: "/tmp".into(),
            stage: Stage::Published,
            envelope_hash: String::new(),
            file_name: None,
            temp_path: None,
            final_path: None,
            temp_identity: None,
            size_bytes: 0,
            file_hash: None,
            receipt: None,
            updated_at: String::new(),
        };
        assert_eq!(journal_label(&e), ("Kaydedildi, teslim onayı alınamadı", Tone::Warn));
        e.stage = Stage::ReceiptSent;
        assert_eq!(journal_label(&e).1, Tone::Ok);
    }

    #[test]
    fn outgoing_actions() {
        use TransferState::*;
        assert_eq!(out_action(Uploading, None), OutAction::Cancel);
        assert_eq!(out_action(Uploading, Some(true)), OutAction::Resume);
        assert_eq!(out_action(Preparing, Some(false)), OutAction::Cancel);
        assert_eq!(out_action(Failed, None), OutAction::Resend);
        assert_eq!(out_action(Expired, None), OutAction::Resend);
        assert_eq!(out_action(Delivered, None), OutAction::None);
        assert_eq!(out_action(Cancelled, None), OutAction::None);
    }

    #[test]
    fn source_validation() {
        let dir = std::env::temp_dir().join(format!("guide-desktop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = |name: &str, len: u64| {
            let p = dir.join(name);
            std::fs::File::create(&p).unwrap().set_len(len).unwrap();
            p
        };
        assert_eq!(validate_source(&f("bos.bin", 0)), Ok(0));
        assert_eq!(validate_source(&f("tam.bin", MAX_FILE_BYTES)), Ok(MAX_FILE_BYTES));
        let err = validate_source(&f("fazla.bin", MAX_FILE_BYTES + 1)).unwrap_err();
        assert!(err.contains("1.000.000.001") && err.contains("1.000.000.000"), "{err}");
        assert!(validate_source(&dir).unwrap_err().contains("normal dosya"));
        assert_eq!(validate_source(&dir.join("yok")), Err("Dosya bulunamadı.".into()));
        assert!(validate_source(&f("ğüşİçö ad.txt", 3)).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wizard_validation() {
        assert!(validate_edge_url("https://guide.test:8443").is_ok());
        assert_eq!(validate_edge_url("http://x"), Err("Adres https:// ile başlamalı."));
        assert_eq!(validate_edge_url(" "), Err("Kurum adresini girin."));
        assert_eq!(validate_enroll("", "a", "b"), Err("Kayıt kodunu girin."));
        assert!(validate_enroll("K", "a", "b").is_ok());
    }

    #[test]
    fn gui_wording_has_no_cli_commands() {
        let errs = [
            ClientError::NotLoggedIn,
            ClientError::Profile("x".into()),
            ClientError::Tls("x".into()),
            ClientError::FingerprintChanged {
                device_id: uuid::Uuid::nil(),
                stored: "a".into(),
                current: "b".into(),
            },
            ClientError::FingerprintUnconfirmed {
                device_id: uuid::Uuid::nil(),
                fingerprint: "a".into(),
            },
            ClientError::State("x".into()),
            ClientError::TrustRequired(vec![]),
            ClientError::ProfileInUse,
            ClientError::EnrollmentUnconfirmed("x".into()),
            ClientError::SenderKeyChanged(Box::new(guide_client::PendingTrust {
                entry: guide_contracts::DirectoryEntry {
                    user_id: uuid::Uuid::nil(),
                    display_name: String::new(),
                    device_id: uuid::Uuid::nil(),
                    device_name: String::new(),
                    key_version: 1,
                    sign_public_key: String::new(),
                    wrap_public_key: String::new(),
                    fingerprint: "b".into(),
                },
                status: guide_client::TrustStatus::Changed,
                stored: Some("a".into()),
                stored_name: None,
                known_devices_of_user: 0,
                new_member: false,
            })),
            ClientError::DevicePending {
                request_id: String::new(),
            },
            ClientError::KeyStore("x".into()),
            ClientError::Api {
                status: 401,
                code: "unauthorized".into(),
                request_id: String::new(),
                retryable: false,
                field_errors: None,
            },
        ];
        for e in &errs {
            let s = gui_suggestion(e);
            assert!(!s.contains("guide ") && !s.contains("--") && !s.contains('`'), "{s}");
        }
        let pending = ClientError::Api {
            status: 403,
            code: "device_pending".into(),
            request_id: String::new(),
            retryable: false,
            field_errors: None,
        };
        assert!(UiError::from(&pending).is_device_pending());
        let conflict = UiError::from(&ClientError::from_api(
            409,
            br#"{"code":"version_conflict","requestId":"r","retryable":false}"#,
        ));
        assert!(!conflict.text().contains("version_conflict") && conflict.note.is_empty());
        let internal = UiError::from(&ClientError::from_api(
            500,
            br#"{"code":"internal","requestId":"r-1","retryable":false}"#,
        ));
        assert_eq!(internal.note, "İstek kimliği: r-1");
        assert!(
            UiError::from(&ClientError::from_api(
                403,
                br#"{"code":"device_pending","requestId":"r","retryable":false}"#
            ))
            .is_device_pending()
        );
    }

    #[test]
    fn message_labels() {
        assert_eq!(delivery_label(2, 3).0, "2/3 cihaza teslim");
        assert_eq!(delivery_label(3, 3).1, Tone::Ok);
        assert_eq!(delivery_label(0, 3).1, Tone::Muted);
    }

    #[test]
    fn outgoing_bubble_has_three_states_and_partial_reads() {
        let mut m = StoredMessage {
            message_id: uuid::Uuid::nil(),
            conversation_id: uuid::Uuid::nil(),
            sender_user_id: uuid::Uuid::nil(),
            sender_device_id: uuid::Uuid::nil(),
            sent_at: String::new(),
            received_at: String::new(),
            text: String::new(),
            reply_to: None,
            transfer_ids: vec![],
            outgoing: true,
            sender_trust: guide_client::localstore::SenderTrust::Known,
            delivered_devices: 1,
            recipient_devices: 4,
            read_users: 0,
            recipient_users: 3,
            sender_fingerprint: None,
        };
        assert_eq!(message_status(&m).0, "message-delivered-partial");
        m.delivered_devices = 0;
        assert_eq!(message_status(&m).1, "Gönderildi");
        m.delivered_devices = 4;
        assert_eq!(message_status(&m).0, "message-delivered");
        m.read_users = 1;
        assert_eq!(message_status(&m).1, "1/3 okudu");
        m.read_users = 3;
        assert_eq!(message_status(&m), ("message-read", "Okundu".into(), Tone::Ok));
        let off = time::UtcOffset::from_hms(3, 0, 0).unwrap();
        let now = time::OffsetDateTime::parse("2026-12-16T12:00:00Z", &time::format_description::well_known::Rfc3339)
            .unwrap();
        assert_eq!(format_message_time("2026-12-16T07:05:00Z", off, now), "10:05");
        assert!(format_message_time("2026-12-14T07:05:00Z", off, now).contains("2026"));
        assert_eq!(format_message_time("bozuk", off, now), "—");
        // A wrong clock of the sender is named, and only for what came in.
        m.received_at = "2026-12-16T10:00:00Z".into();
        m.sent_at = "2026-12-09T10:00:00Z".into();
        assert_eq!(clock_note(&m), None);
        m.outgoing = false;
        assert_eq!(clock_note(&m).as_deref(), Some("Gönderenin saati 7 gün geride."));
        m.sent_at = "2026-12-16T10:05:00Z".into();
        assert_eq!(clock_note(&m), None);
        m.sent_at = "2026-12-16T12:30:00Z".into();
        assert_eq!(clock_note(&m).as_deref(), Some("Gönderenin saati 2 saat ileride."));
    }

    #[test]
    fn fingerprint_groups() {
        assert_eq!(group_fingerprint("abcdefghij"), "abcd efgh ij");
    }
}

// ------------------------------------------------------------------ icons (embedded, see assets.rs)

pub const ALL_STATES: [TransferState; 11] = [
    TransferState::Preparing,
    TransferState::Negotiating,
    TransferState::Direct,
    TransferState::Uploading,
    TransferState::Queued,
    TransferState::Downloading,
    TransferState::Delivered,
    TransferState::Expired,
    TransferState::Cancelled,
    TransferState::Rejected,
    TransferState::Failed,
];

pub fn state_icon(s: TransferState) -> &'static str {
    match s {
        TransferState::Preparing => "status-preparing",
        TransferState::Negotiating => "status-negotiating",
        TransferState::Direct => "status-direct",
        TransferState::Uploading => "status-uploading",
        TransferState::Queued => "status-queued",
        TransferState::Downloading => "status-downloading",
        TransferState::Delivered => "status-delivered",
        TransferState::Expired => "status-expired",
        TransferState::Cancelled => "status-cancelled",
        TransferState::Rejected => "status-rejected",
        TransferState::Failed => "status-failed",
    }
}

pub fn route_icon(r: Route) -> Option<&'static str> {
    match r {
        Route::None => None,
        Route::P2p => Some("route-p2p"),
        Route::Tcp => Some("route-tcp"),
        Route::Store => Some("route-store"),
    }
}

pub fn delivery_icon(delivered: u64, total: u64) -> &'static str {
    if total > 0 && delivered >= total {
        "message-delivered"
    } else if delivered > 0 {
        "message-delivered-partial"
    } else {
        "message-sent"
    }
}

/// Outgoing bubble: one tick (sent), two grey ticks (delivered), two blue ticks (read by every
/// other member at send time). A partly read group message shows "2/3 okudu".
pub fn message_status(m: &StoredMessage) -> (&'static str, String, Tone) {
    match m.status() {
        OutgoingStatus::Read => ("message-read", "Okundu".into(), Tone::Ok),
        _ if m.read_users > 0 => (
            delivery_icon(m.delivered_devices, m.recipient_devices),
            format!("{}/{} okudu", group_int(m.read_users), group_int(m.recipient_users)),
            Tone::Info,
        ),
        OutgoingStatus::Delivered => ("message-delivered", "Teslim edildi".into(), Tone::Info),
        OutgoingStatus::Sent if m.delivered_devices > 0 => {
            let (label, tone) = delivery_label(m.delivered_devices, m.recipient_devices);
            ("message-delivered-partial", label, tone)
        }
        OutgoingStatus::Sent => ("message-sent", "Gönderildi".into(), Tone::Muted),
    }
}

/// Button label → icon. The label stays; the icon only repeats it.
pub const ACTION_ICONS: &[(&str, &str)] = &[
    ("Gönder", "send"),
    ("Kabul et", "accept"),
    ("Onayla ve gönder", "accept"),
    ("Onayla ve al", "accept"),
    ("Reddet", "reject"),
    ("Gönderme", "cancel"),
    ("Alma", "cancel"),
    ("İptal et", "cancel"),
    ("Vazgeç", "cancel"),
    ("Devam et", "retry"),
    ("Teslim onayını yeniden gönder", "retry"),
    ("Yenile", "refresh"),
    ("Dizini yenile", "refresh"),
    ("Durumu yenile", "refresh"),
    ("Yeniden ölç", "refresh"),
    ("Çıkış yap", "logout"),
    ("Gruptan ayrıl", "logout"),
    ("Dosya seç…", "attach"),
    ("Dosya ekle…", "attach"),
    ("CA dosyası seç…", "ca-chain"),
    ("İmzalı sertifikayı içe aktar…", "certificate"),
    ("Cihazı kaydet", "enrollment-code"),
    ("Cihazı kaydet (içe alınan sertifikayla)", "enrollment-code"),
    ("Giriş", "key"),
    ("Girişe geç", "key"),
    ("Kişisel mesaj", "chat"),
    ("Grup oluştur", "chat-group"),
    ("Grubu oluştur", "chat-group"),
    ("Üyeler", "members"),
    ("Yanıtla", "reply"),
];

pub fn action_icon(label: &str) -> Option<&'static str> {
    ACTION_ICONS.iter().find(|(l, _)| *l == label).map(|(_, i)| *i)
}

/// Icon for a status badge: transfer states by label, otherwise by tone.
pub fn badge_icon(text: &str, t: Tone) -> Option<&'static str> {
    if let Some(s) = ALL_STATES.iter().find(|s| state_label(**s).0 == text) {
        return Some(state_icon(*s));
    }
    match text {
        "Onay bekleniyor" | "Kayıt reddedildi" => {
            return Some(if text.starts_with("Kayıt") {
                "status-rejected"
            } else {
                "fingerprint"
            });
        }
        "Onaylandı" | "Doğrulanmış anahtar" | "Doğrulanmış gönderen" => return Some("accept"),
        "İlk tanışma" | "Yeni cihaz" | "Yeni üye" | "Gönderen onaylanmadı" => return Some("fingerprint"),
        "Parmak izi değişti"
        | "Cihazın sahibi değişti"
        | "Gönderen anahtarı değişti"
        | "Sunucu teslim edildi diyor, makbuz doğrulanamadı" => return Some("warning"),
        _ => {}
    }
    match t {
        Tone::Ok => Some("status-delivered"),
        Tone::Err => Some("status-failed"),
        Tone::Warn => Some("warning"),
        Tone::Info => Some("info"),
        Tone::Muted => None,
    }
}
