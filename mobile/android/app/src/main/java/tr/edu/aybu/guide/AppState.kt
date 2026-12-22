package tr.edu.aybu.guide

import android.content.Context
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.guide_mobile_core.Approval
import uniffi.guide_mobile_core.Chat
import uniffi.guide_mobile_core.Contact
import uniffi.guide_mobile_core.CoreEvent
import uniffi.guide_mobile_core.CoreException
import uniffi.guide_mobile_core.EnrollmentPoll
import uniffi.guide_mobile_core.EventListener
import uniffi.guide_mobile_core.GuideCore
import uniffi.guide_mobile_core.Me
import uniffi.guide_mobile_core.Message
import uniffi.guide_mobile_core.PendingDevice
import uniffi.guide_mobile_core.ProfileStatus
import uniffi.guide_mobile_core.ReadReceipts
import uniffi.guide_mobile_core.TransferInfo
import uniffi.guide_mobile_core.TransferLists

/** İlerleme: (tamamlanan, toplam, evre). */
data class Progress(val done: Long, val total: Long, val phase: String)

/** Kullanıcıya gösterilip onay beklenen parmak izleri; onaylanırsa [onApprove] aynı izlerle yeniden dener. */
class TrustPrompt(
    val pending: List<PendingDevice>, val receiving: Boolean, val onCancel: () -> Unit, val onApprove: (List<Approval>) -> Unit,
)

/** Çekirdek ile arayüz arasındaki durum. Tüm alanlar ana iş parçacığında değiştirilir. */
class AppState(private val ctx: Context) : EventListener {
    private val main = Handler(Looper.getMainLooper())
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    var fatal by mutableStateOf<String?>(null); private set
    var status by mutableStateOf<ProfileStatus?>(null); private set
    var me by mutableStateOf<Me?>(null); private set
    var busy by mutableStateOf(false); private set
    var notice by mutableStateOf<String?>(null)
    var trustPrompt by mutableStateOf<TrustPrompt?>(null); private set
    var enrollFingerprint by mutableStateOf<String?>(null); private set
    var pollResult by mutableStateOf<EnrollmentPoll?>(null); private set

    var transfers by mutableStateOf(TransferLists(emptyList(), emptyList())); private set
    val progress = mutableStateMapOf<String, Progress>()
    val received = mutableStateMapOf<String, String>()
    var chats by mutableStateOf<List<Chat>>(emptyList()); private set
    var contacts by mutableStateOf<List<Contact>>(emptyList()); private set
    var openChatId by mutableStateOf<String?>(null); private set
    var reconnecting by mutableStateOf(false); private set
    /** Ön plandaki üst bildirim (yeni mesaj / dosya). */
    var banner by mutableStateOf<String?>(null)
    var replyTo by mutableStateOf<Message?>(null)
    private val prefs = ctx.getSharedPreferences("received", Context.MODE_PRIVATE)
    val messages = mutableStateListOf<Message>()
    /** Sohbet başına yazılan metin; yalnız gönderim başarılı olunca silinir. */
    val drafts = mutableStateMapOf<String, String>()
    var readReceipts by mutableStateOf<ReadReceipts?>(null); private set
    /** Etkinlik ön planda mı (onResume/onPause); okundu bilgisi yalnız ön plandayken gider. */
    var foreground = false

    private val core: GuideCore? = try {
        GuideCore(ctx.filesDir.absolutePath, PROFILE, KeystoreSecretStore(ctx.filesDir, PROFILE), this)
    } catch (e: CoreException) {
        fatal = describe(e); null
    }

    val receivedDir: File get() = File(ctx.filesDir, "received").apply { mkdirs() }
    private val outgoingDir: File get() = File(ctx.filesDir, "outgoing").apply { mkdirs() }

    init {
        // Önceki çalışmadan kalan şifresiz kopyalar: gönderim ya da onay yarıda kalmış.
        outgoingDir.deleteRecursively()
        prefs.all.forEach { (k, v) -> if (v is String && File(v).exists()) received[k] = v }
        launch { refreshStatus(); if (status?.step == uniffi.guide_mobile_core.SetupStep.LOGIN) restore() }
    }

    // ----------------------------------------------------------------- yardımcılar

    /** Çekirdek çağrısı: meşgul göstergesi + hata → bildirim. */
    private fun launch(showBusy: Boolean = true, block: suspend (GuideCore) -> Unit): Job = scope.launch {
        val c = core ?: return@launch
        if (showBusy) busy = true
        try {
            block(c)
        } catch (e: CoreException) {
            if (e is CoreException.NotLoggedIn) me = null
            notice = describe(e)
        } finally {
            if (showBusy) busy = false
        }
    }

    private suspend fun refreshStatus() {
        core?.let { status = it.status() }
    }

    // ----------------------------------------------------------------- kurulum ve oturum

    fun configure(edgeUrl: String, caPem: String) = launch { status = it.configure(edgeUrl.trim(), caPem) }

    fun enroll(code: String, user: String, password: String, deviceName: String) = launch {
        pollResult = null
        val r = it.enroll(code, user, password, deviceName)
        enrollFingerprint = r.deviceFingerprint
        refreshStatus()
    }

    fun poll() = launch {
        val r = it.pollEnrollment()
        pollResult = r
        refreshStatus()
    }

    private var pollJob: Job? = null
    fun startPolling() {
        if (pollJob?.isActive == true) return
        pollJob = scope.launch {
            while (isActive && status?.step == uniffi.guide_mobile_core.SetupStep.AWAITING) {
                launch(showBusy = false) { c -> pollResult = c.pollEnrollment(); refreshStatus() }.join()
                if (pollResult == EnrollmentPoll.REJECTED) break
                delay(5_000)
            }
        }
    }

    fun login(user: String, password: String) = launch {
        me = it.login(user, password)
        refreshStatus()
        refreshAll()
    }

    fun restore() = launch {
        me = it.restoreSession()
        refreshStatus()
        if (me != null) refreshAll()
    }

    private var reconnectJob: Job? = null
    private fun reconnect() {
        if (reconnectJob?.isActive == true) return
        reconnectJob = scope.launch {
            var wait = 2_000L
            while (isActive && reconnecting && me != null) {
                delay(wait)
                val c = core ?: return@launch
                try {
                    val m = c.restoreSession()
                    if (m == null) { me = null; reconnecting = false; refreshStatus(); return@launch }
                    me = m; reconnecting = false; refreshAll(); return@launch
                } catch (_: CoreException) {
                    wait = (wait * 2).coerceAtMost(30_000L)
                }
            }
        }
    }

    fun logout() = launch {
        it.logout()
        clearSession()
        refreshStatus()
    }

    private fun clearSession() {
        me = null
        cancelTrust()
        transfers = TransferLists(emptyList(), emptyList())
        progress.clear(); chats = emptyList(); contacts = emptyList(); readReceipts = null
        openChatId = null; messages.clear(); replyTo = null; drafts.clear()
    }

    /** Kurulumu baştan almak için kurum adımına dön (yalnız giriş yapılmamışken). */
    fun backToInstitution() { status = status?.copy(step = uniffi.guide_mobile_core.SetupStep.INSTITUTION) }

    // ----------------------------------------------------------------- listeler

    fun refreshAll() {
        refreshTransfers(); refreshChats(); refreshContacts(); refreshReadReceipts()
    }

    fun refreshReadReceipts() = launch(false) { readReceipts = it.readReceipts() }

    fun setReadReceipts(on: Boolean) = launch { readReceipts = it.setReadReceipts(on) }

    /**
     * mark_read noktası: sohbet ekranda ve uygulama ön planda. Çekirdek yalnız yeni gelen mesaj
     * varsa ve kurum politikası ile kullanıcı tercihi açıksa bildirir.
     */
    fun markRead() {
        val id = openChatId ?: return
        if (!foreground || me == null) return
        launch(false) { it.markChatRead(id) }
    }

    fun refreshTransfers() = launch(false) { transfers = it.transfers(); reconnecting = false }
    fun refreshChats() = launch(false) { chats = it.chats() }
    /** Dizinin tamamı; arama ekranda, bu liste üzerinde yapılır. */
    fun refreshContacts() = launch(false) { contacts = it.directory(null) }

    // ----------------------------------------------------------------- aktarımlar

    fun accept(id: String) = attempt(receiving = true) { c, approvals ->
        val r = try {
            c.acceptTransfer(id, receivedDir.absolutePath, approvals)
        } finally {
            progress.remove(id)
        }
        remember(id, r.path)
        notice = "Dosya alındı ve doğrulandı: ${File(r.path).name}"
        transfers = c.transfers()
    }

    private fun remember(id: String, path: String) {
        received[id] = path
        prefs.edit().putString(id, path).apply()
    }

    fun transfer(id: String): TransferInfo? =
        transfers.inbox.firstOrNull { it.transferId == id } ?: transfers.outbox.firstOrNull { it.transferId == id }

    fun reject(id: String) = launch { it.rejectTransfer(id); transfers = it.transfers() }
    fun cancel(id: String) = launch { it.cancelTransfer(id); transfers = it.transfers() }

    /** SAF ile seçilen dosyayı uygulama dizinine kopyalar (çekirdek yol ister); olmazsa bildirir, null döner. */
    private suspend fun importUri(uri: Uri): File? {
        val dir = File(outgoingDir, UUID.randomUUID().toString())
        return try {
            withContext(Dispatchers.IO) {
                val name = ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    if (c.moveToFirst()) c.getString(0) else null
                }?.replace('/', '_')?.takeIf { it.isNotBlank() && it != "." && it != ".." } ?: "dosya"
                dir.mkdirs()
                File(dir, name).also { f ->
                    ctx.contentResolver.openInputStream(uri)!!.use { i -> f.outputStream().use { o -> i.copyTo(o) } }
                }
            }
        } catch (e: Exception) {
            dir.deleteRecursively()
            if (e is CancellationException) throw e
            notice = "Dosya eklenemedi. Başka bir dosya seçin."
            null
        }
    }

    /**
     * Gönderim ya da alım ([receiving]): parmak izi onayı gerekirse sorar ve onaylanan izlerle yeniden dener. [onDone] iş bitince
     * (başarı, hata ya da vazgeçme) bir kez çağrılır; onay beklerken çağrılmaz.
     */
    private fun attempt(
        receiving: Boolean = false, approvals: List<Approval> = emptyList(), onDone: () -> Unit = {},
        block: suspend (GuideCore, List<Approval>) -> Unit,
    ): Job = launch { c ->
        var waiting = false
        try {
            block(c, approvals)
        } catch (e: CoreException.TrustRequired) {
            waiting = true
            cancelTrust()
            trustPrompt = TrustPrompt(e.pending, receiving, onDone) { more -> attempt(receiving, approvals + more, onDone, block) }
        } finally {
            if (!waiting) onDone()
        }
    }

    fun approveTrust() {
        val p = trustPrompt ?: return
        trustPrompt = null
        p.onApprove(p.pending.map { Approval(it.contact.deviceId, it.contact.fingerprint) })
    }

    fun cancelTrust() {
        val p = trustPrompt ?: return
        trustPrompt = null
        p.onCancel()
    }

    /** Seçilen dosyanın şifresiz kopyasıyla gönderim; kopya iş bitince silinir. */
    private fun withCopy(uri: Uri, block: suspend (GuideCore, File, List<Approval>) -> Unit) = launch {
        val f = importUri(uri) ?: return@launch
        attempt(onDone = { f.parentFile?.deleteRecursively() }) { c, approvals -> block(c, f, approvals) }.join()
    }

    fun sendFile(contact: Contact, uri: Uri) = withCopy(uri) { c, f, approvals ->
        c.sendFile(contact.deviceId, f.absolutePath, approvals.lastOrNull { it.deviceId == contact.deviceId }?.fingerprint)
        transfers = c.transfers()
        if (approvals.isNotEmpty()) contacts = c.directory(null)
    }

    // ----------------------------------------------------------------- mesajlar

    fun openChat(id: String?) {
        openChatId = id
        replyTo = null
        messages.clear()
        if (id != null) launch(false) { showMessages(it, id); markRead() }
    }

    /** Yanıt gelene kadar başka sohbete geçilmiş olabilir: yalnız hâlâ açık olan sohbetin mesajları gösterilir. */
    private suspend fun showMessages(c: GuideCore, id: String) {
        if (openChatId != id) return
        val m = c.openChat(id)
        if (openChatId == id) { messages.clear(); messages.addAll(m) }
    }

    fun sendMessage() {
        val id = openChatId ?: return
        val text = drafts[id].orEmpty()
        val reply = replyTo
        attempt { c, approvals ->
            c.sendMessage(id, text.trim(), reply?.messageId, approvals)
            sent(c, id, text, reply)
        }
    }

    /** Dosyayı taslaktaki metinle paylaşır. */
    fun shareFile(uri: Uri) {
        val id = openChatId ?: return
        val text = drafts[id].orEmpty()
        val reply = replyTo
        withCopy(uri) { c, f, approvals ->
            c.shareFile(id, f.absolutePath, text.trim(), approvals).missedNote?.let { notice = it }
            sent(c, id, text, reply)
            transfers = c.transfers()
        }
    }

    /** Taslak ve yanıt, gönderim sürerken değiştirilmediyse kapanır. */
    private suspend fun sent(c: GuideCore, id: String, text: String, reply: Message?) {
        if (drafts[id] == text) drafts.remove(id)
        if (replyTo?.messageId == reply?.messageId) replyTo = null
        showMessages(c, id)
        chats = c.chats()
    }

    fun createChat(members: List<Contact>, title: String) = launch { c ->
        val users = members.map { it.userId }.distinct()
        val chat = if (users.size == 1 && title.isBlank()) c.createDirectChat(users[0]) else c.createGroupChat(title.ifBlank { "Grup" }, users)
        chats = c.chats()
        openChat(chat.conversationId)
    }

    fun leaveChat(id: String) = launch { c ->
        c.leaveChat(id)
        if (openChatId == id) openChat(null)
        chats = c.chats()
    }

    // ----------------------------------------------------------------- olaylar (Rust iş parçacığı)

    override fun onEvent(event: CoreEvent) {
        main.post { handle(event) }
    }

    private fun handle(e: CoreEvent) {
        when (e) {
            is CoreEvent.TransferProgress -> progress[e.transferId] = Progress(e.done.toLong(), e.total.toLong(), e.phase.name)
            is CoreEvent.TransferState -> { progress.remove(e.transferId); refreshTransfers() }
            is CoreEvent.SendStarted -> refreshTransfers()
            is CoreEvent.FileSaved -> { remember(e.transferId, e.path); progress.remove(e.transferId); refreshTransfers() }
            is CoreEvent.ReceiptSent -> refreshTransfers()
            is CoreEvent.ReceiptPending -> notice = "Dosya kaydedildi; teslim bildirimi daha sonra gönderilecek."
            is CoreEvent.ReceiveFailed -> { progress.remove(e.transferId); notice = e.suggestion; refreshTransfers() }
            is CoreEvent.Realtime -> {
                launch(false) { c ->
                    transfers = c.transfers()
                    reconnecting = false
                    // Edge olayı gönderen cihaza da yollar; yalnız alıcıya haber verilir.
                    if (e.kind == "transfer.available" && transfers.inbox.any { it.transferId == e.transferId && it.state == "QUEUED" }) {
                        banner = "Yeni dosya geldi"
                    }
                }
                if (e.kind.startsWith("message") || e.kind.startsWith("conversation")) refreshChats()
            }
            is CoreEvent.Reconnecting -> reconnecting = true
            is CoreEvent.MessagesSynced, is CoreEvent.MessageSent, is CoreEvent.ConversationChanged -> {
                reconnecting = false
                if (e is CoreEvent.MessagesSynced && e.newMessages.isNotEmpty() && e.conversations.any { it != openChatId }) {
                    banner = if (e.newMessages.size == 1) "Yeni mesaj" else "${e.newMessages.size} yeni mesaj"
                }
                refreshChats()
                openChatId?.let { id -> launch(false) { c -> showMessages(c, id); markRead() } }
            }
            is CoreEvent.ReceiptsChanged -> if (e.conversationId == openChatId) {
                launch(false) { c -> showMessages(c, e.conversationId) }
            }
            is CoreEvent.SessionEnded -> {
                if (e.error == null) {
                    clearSession()
                    launch(false) { refreshStatus() }
                } else {
                    // Bağlantı koptu: oturumu (yenileme belirteciyle) yeniden kurmayı dene, kullanıcıyı çıkarma.
                    reconnecting = true
                    reconnect()
                }
            }
            is CoreEvent.BackgroundError -> notice = e.message
        }
    }

    companion object {
        const val PROFILE = "default"

        fun describe(e: CoreException): String = when (e) {
            is CoreException.Failed -> e.suggestion.ifBlank { "İşlem tamamlanamadı. Yeniden deneyin." }
            is CoreException.TrustRequired -> "Parmak izi onayı gerekli."
            is CoreException.NotLoggedIn -> "Önce giriş yapın."
            is CoreException.Invalid -> "Geçersiz girdi: ${e.message}"
        }
    }
}

/** Parmak izini 4'erli öbeklere ayırır. */
fun groupFingerprint(fp: String?): String =
    fp.orEmpty().filter { !it.isWhitespace() }.chunked(4).joinToString(" ")
