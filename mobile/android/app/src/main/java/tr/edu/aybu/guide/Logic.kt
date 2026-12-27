package tr.edu.aybu.guide

import java.time.LocalDate
import java.time.OffsetDateTime
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Locale
import uniffi.guide_mobile_core.Approval
import uniffi.guide_mobile_core.CertState
import uniffi.guide_mobile_core.Contact
import uniffi.guide_mobile_core.Direction
import uniffi.guide_mobile_core.PendingDevice
import uniffi.guide_mobile_core.ReceiptState
import uniffi.guide_mobile_core.TransferInfo
import uniffi.guide_mobile_core.Trust
import uniffi.guide_mobile_core.TrustReason

// Android sınıfı kullanmayan kararlar ve metinler: birim testleri telefonsuz koşar. Metinler iOS (Logic.swift) ile aynıdır.

val TR: Locale = Locale.forLanguageTag("tr")

enum class Tone { Ok, Warn, Err, Info }

// ----------------------------------------------------------------- listeler

/** Bir listenin hali. [loaded]: sunucu yanıt verdi ya da vermeyeceği anlaşıldı. [problem]: neden yenilenemediği. */
data class ListState(val loaded: Boolean = false, val problem: String? = null)

/** Liste boşken ekranda ne yazacağı; hata ve bekleme "Henüz mesaj yok" diye gösterilmez. */
enum class Blank { LOADING, FAILED, NONE }

fun ListState.blank(): Blank = when {
    problem != null -> Blank.FAILED
    !loaded -> Blank.LOADING
    else -> Blank.NONE
}

/** Doğrulanamayan mesajlar hiçbir sohbette görünmez; bu satır olmadan sessizce eksik kalırlar. */
fun failedNotice(count: Long): String? = if (count == 0L) null
    else "$count mesaj doğrulanamadığı için gösterilmiyor. Beklediğiniz bir mesaj varsa gönderenden yeniden göndermesini isteyin."

// ----------------------------------------------------------------- oturum ve kayıt

/**
 * Oturumu sürdürme bu hatadan sonra yeniden denensin mi? Ağ her an geri gelebilir. Tanınmayan bir ret sonsuza kadar
 * sorulmaz; süresi biten cihazı yalnız yeniden kayıt kurtarır.
 */
fun keepTrying(code: String, tries: Int): Boolean {
    val c = code.uppercase(Locale.ROOT)
    return when {
        c == "CERT_EXPIRED" -> false
        c in setOf("NETWORK", "KEYSTORE_UNAVAILABLE", "ADDRESS_NOT_ALLOWED", "HTTP_429") || c.startsWith("HTTP_5") -> true
        else -> tries < 5
    }
}

/** Denemeler arasındaki bekleme: 2 saniyeden başlar, 30 saniyede durur. */
fun nextPause(ms: Long): Long = (ms * 2).coerceIn(2_000L, 30_000L)

/** Cihaz kaydının bitişi; yapılacak bir şey yoksa null. */
fun certNotice(state: CertState?, expiresAt: String?, now: ZonedDateTime = ZonedDateTime.now()): String? = when (state) {
    CertState.EXPIRED ->
        "Bu cihazın kaydının süresi doldu. Yöneticinizden yeni kayıt kodu isteyin ve cihazı yeniden kaydedin. Mesajlarınız bu telefonda kalır."
    CertState.EXPIRING_SOON -> {
        val day = parseTime(expiresAt)?.atZoneSameInstant(now.zone)?.format(DateTimeFormatter.ofPattern("d MMMM", TR))
        "Bu cihazın kaydı ${day?.let { "$it günü" } ?: "yakında"} bitiyor. Yenilemek için oturumu kapatıp yeniden giriş yapın."
    }
    CertState.VALID, null -> null
}

// ----------------------------------------------------------------- zaman

fun parseTime(iso: String?): OffsetDateTime? = try {
    iso?.let { OffsetDateTime.parse(it) }
} catch (_: Exception) {
    null
}

/**
 * Bitmemiş aktarımın son alma zamanı. Geri sayım yok: telefonun saati yanlış olabilir, kararı sunucu verir.
 * Son 24 saat öne çıkar.
 */
fun deadline(iso: String, now: ZonedDateTime = ZonedDateTime.now()): Pair<String, Tone>? {
    val t = parseTime(iso)?.atZoneSameInstant(now.zone) ?: return null
    if (!t.isAfter(now)) return "Son alma zamanı geçti" to Tone.Err
    val today: LocalDate = now.toLocalDate()
    val day = when (t.toLocalDate()) {
        today -> "bugün"
        today.plusDays(1) -> "yarın"
        else -> t.format(DateTimeFormatter.ofPattern("d MMMM", TR))
    }
    val tone = if (ChronoUnit.SECONDS.between(now, t) <= 24 * 3600) Tone.Warn else Tone.Info
    return "Son alma: $day ${t.format(DateTimeFormatter.ofPattern("HH.mm"))}" to tone
}

// ----------------------------------------------------------------- aktarımlar

/** Masaüstüyle aynı etiketler (guide-desktop `state_label`); gelen dosyada alıcının gözünden. [saved]: dosya bu telefonda. */
fun transferLabel(t: TransferInfo, saved: Boolean): Pair<String, Tone> {
    val incoming = t.direction == Direction.INCOMING
    if (saved) return "Kaydedildi" to Tone.Ok
    if (t.receipt == ReceiptState.INVALID) return "Makbuz doğrulanamadı" to Tone.Err
    return when (t.state) {
        "PREPARING" -> "Hazırlanıyor" to Tone.Info
        "NEGOTIATING" -> "Bağlantı kuruluyor" to Tone.Info
        "DIRECT" -> "Doğrudan aktarılıyor" to Tone.Info
        "UPLOADING" -> "Yükleniyor" to Tone.Info
        "QUEUED" -> (if (incoming) "Onayınızı bekliyor" else "Kuyrukta, alıcı bekleniyor") to Tone.Warn
        "DOWNLOADING" -> (if (incoming) "İndiriliyor" else "Alıcı indiriyor") to Tone.Info
        // Alınan dosya sonradan telefondan silinmiş olabilir.
        "DELIVERED" -> if (incoming) "Alındı, telefonda yok" to Tone.Info else "Teslim edildi" to Tone.Ok
        "EXPIRED" -> "Süresi doldu" to Tone.Err
        "CANCELLED" -> "İptal edildi" to Tone.Info
        "REJECTED" -> (if (incoming) "Reddedildi" else "Alıcı reddetti") to Tone.Err
        "FAILED" -> "Başarısız" to Tone.Err
        else -> "İşleniyor" to Tone.Info
    }
}

/** Durumun altındaki satır: makbuzun ya da sunucu nedeninin anlattığı ve yapılacak iş; bilgi niteliğindeki kodlar gösterilmez. */
fun transferNote(t: TransferInfo): String? {
    val incoming = t.direction == Direction.INCOMING
    when (t.receipt) {
        ReceiptState.INVALID ->
            return "Sunucu teslim edildi diyor, ama makbuzdaki imza alıcının değil. Dosyayı alıp almadığını alıcıya sorun."
        ReceiptState.UNCHECKED -> return "Makbuz bu cihazda doğrulanmadı."
        ReceiptState.VERIFIED, null -> {}
    }
    if (t.state == "EXPIRED") {
        return if (incoming) "Dosyayı gönderenden yeniden isteyin." else "Gerekiyorsa dosyayı yeniden seçip gönderin."
    }
    return when (t.reason) {
        "RECIPIENT_OFFLINE" -> if (t.terminal) null else "Alıcı şu an çevrimdışı; çevrimiçi olunca iletilecek."
        "SENDER_CANCELLED" -> if (incoming) "Gönderen iptal etti." else null
        "INTEGRITY_FAILED" -> "Dosya doğrulanamadı; yeniden gönderilmesi gerekir."
        "NO_CAPACITY" -> "Kurum sunucusunda yer yok. Daha sonra yeniden deneyin."
        "CHUNK_LOST", "CHUNK_CORRUPT", "RESTORED_WITHOUT_DATA" -> "Dosya sunucuda kullanılamıyor; yeniden gönderilmesi gerekir."
        else -> null
    }
}

/** Paylaşılan dosya her alıcı cihaz için ayrı aktarımdır ([devices]); bozuk makbuz teslim sayılmaz. */
fun sharedState(all: List<TransferInfo>, devices: Int): String =
    "${all.count { it.state == "DELIVERED" && it.receipt != ReceiptState.INVALID }}/$devices cihaza teslim edildi"

/** Paylaşılan dosyanın dikkat isteyen aktarımı: önce bozuk makbuz, sonra bitmemiş olan. */
fun notedTransfer(all: List<TransferInfo>): TransferInfo? =
    all.firstOrNull { it.receipt == ReceiptState.INVALID } ?: all.firstOrNull { !it.terminal } ?: all.firstOrNull()

/** Karar bekleyen dosyanın göndereni onaylı değilse uyarı. */
fun senderNote(t: TransferInfo): Pair<String, Tone>? {
    if (t.direction != Direction.INCOMING || t.terminal) return null
    return when (t.senderTrust) {
        Trust.NEW -> "Gönderenin cihazını henüz doğrulamadınız" to Tone.Warn
        Trust.CHANGED -> "Gönderenin cihazı değişti" to Tone.Err
        Trust.KNOWN, null -> null
    }
}

// ----------------------------------------------------------------- parmak izi ve güven

/** Parmak izini 4'erli öbeklere ayırır. */
fun groupFingerprint(fp: String?): String =
    fp.orEmpty().filter { !it.isWhitespace() }.chunked(4).joinToString(" ")

/** Onayın neye izin vereceği. */
enum class TrustUse { SEND, RECEIVE, REVIEW }

/** Onaylanandan farklı olan cihaz toplu onayla geçmez, tek tek işaretlenir. */
fun needsOwnTick(d: PendingDevice): Boolean = d.reason == TrustReason.KEY_CHANGED || d.reason == TrustReason.OWNER_CHANGED

/** Tek yanıtın onayları; değişen bir cihaz işaretlenmemişse null. */
fun approvals(pending: List<PendingDevice>, ticked: Set<String>): List<Approval>? =
    if (pending.any { needsOwnTick(it) && it.contact.deviceId !in ticked }) null
    else pending.map { Approval(it.contact.deviceId, it.contact.fingerprint) }

fun trustTitle(pending: List<PendingDevice>): String {
    val reasons = pending.map { it.reason }.toSet()
    return when {
        TrustReason.KEY_CHANGED in reasons -> "Parmak izi değişti"
        TrustReason.OWNER_CHANGED in reasons -> "Cihazın sahibi farklı görünüyor"
        reasons == setOf(TrustReason.NEW_GROUP_MEMBER) -> "Gruba yeni üye eklendi"
        reasons == setOf(TrustReason.ADDITIONAL_DEVICE) -> "Yeni cihaz eklendi"
        else -> "Kişiyi doğrulayın"
    }
}

/** Başlığın altındaki satır: henüz ne olmadı ve onay ne kadar geçerli. */
fun trustIntro(use: TrustUse): String = when (use) {
    TrustUse.SEND -> "Henüz hiçbir şey gönderilmedi. "
    TrustUse.RECEIVE -> "Dosya henüz indirilmedi. "
    TrustUse.REVIEW -> ""
} + "Onayınız hatırlanır, bu cihaz için yeniden sorulmaz."

/** Bu cihaz neden soruluyor ve ne yapmalı? Olağan neden zararsızdır; metin suçlamaz, yönlendirir. */
fun trustText(d: PendingDevice, myId: String?): String {
    val c = d.contact
    val compare = "Aşağıdaki parmak izini kişinin kendi Ayarlar ekranındakiyle yüz yüze ya da telefonda karşılaştırın."
    val text = when (d.reason) {
        TrustReason.KEY_CHANGED ->
            "Bu cihazın parmak izi, daha önce onayladığınızdan farklı. Uygulama yeniden kurulmuş olabilir; kişiye sormadan emin olamazsınız. $compare"
        TrustReason.OWNER_CHANGED ->
            (d.storedName?.let { "Bu cihazı $it adıyla onaylamıştınız, şimdi ${c.displayName} adıyla görünüyor." }
                ?: "Onayladığınız bu cihaz şimdi ${c.displayName} adına kayıtlı görünüyor.") + " Nedenini kişiye sorun. $compare"
        TrustReason.FIRST_MEETING, TrustReason.ADDITIONAL_DEVICE -> when {
            c.userId == myId -> return "Hesabınıza yeni bir cihaz eklendi: ${c.deviceName}. Bu cihazı siz eklediyseniz parmak izini o cihazın Ayarlar ekranındakiyle karşılaştırın. Siz eklemediyseniz onaylamayın ve yöneticinize haber verin."
            d.reason == TrustReason.FIRST_MEETING -> "Bu kişinin cihazını ilk kez görüyorsunuz. $compare"
            else -> "${c.displayName} hesabına yeni bir cihaz eklendi: ${c.deviceName}. Cihaz değiştirmiş olabilir, kendisine sorun. $compare"
        }
        TrustReason.NEW_GROUP_MEMBER -> return "${c.displayName} bu gruba eklendi. Onaylarsanız bundan sonraki mesajlarınızı o da okur. " +
            if (c.trust == Trust.KNOWN) "Cihazını daha önce doğruladınız." else compare
    }
    return if (d.newMember) "$text Bu kişi gruba da yeni eklendi." else text
}

/** [declineFirst]: onaylanmış bir şey değiştiyse büyük düğme vazgeçmektir. */
data class TrustButtons(val approve: String, val decline: String, val declineFirst: Boolean)

fun trustButtons(pending: List<PendingDevice>, use: TrustUse): TrustButtons {
    val compared = pending.any { it.reason != TrustReason.NEW_GROUP_MEMBER || it.contact.trust != Trust.KNOWN }
    return TrustButtons(
        when (use) {
            TrustUse.SEND -> if (compared) "Karşılaştırdım, gönder" else "Onayla ve gönder"
            TrustUse.RECEIVE -> "Karşılaştırdım, al"
            TrustUse.REVIEW -> "Karşılaştırdım, doğrula"
        },
        when (use) {
            TrustUse.SEND -> "Gönderme"
            TrustUse.RECEIVE -> "Şimdi alma"
            TrustUse.REVIEW -> "Vazgeç"
        },
        pending.any(::needsOwnTick),
    )
}

/** Kişi kartındaki durum satırı. [others]: aynı kişinin öteki cihazları. */
fun trustStateText(c: Contact, others: List<Contact>, myId: String?): String = when (c.trust) {
    Trust.KNOWN -> "Bu cihazı doğruladınız ve parmak izi değişmedi."
    Trust.CHANGED -> "Bu cihazın parmak izi ya da sahibi, onayladığınızdan farklı. Cihaz yeniden kurulmuş olabilir. Yeni izi kişiyle yüz yüze ya da telefonda karşılaştırın."
    Trust.NEW -> when {
        c.userId == myId -> "Hesabınıza eklenen başka bir cihaz. Siz eklemediyseniz onaylamayın ve yöneticinize haber verin."
        others.any { it.trust == Trust.KNOWN } ->
            "Bu kişinin başka bir cihazını doğrulamıştınız, bu cihaz yeni. Kendisine sorun ve aşağıdaki izi kişinin kendi Ayarlar ekranındakiyle yüz yüze ya da telefonda karşılaştırın."
        else -> "Bu cihazı henüz doğrulamadınız. Aşağıdaki izi kişinin kendi Ayarlar ekranındakiyle yüz yüze ya da telefonda karşılaştırın."
    }
}
