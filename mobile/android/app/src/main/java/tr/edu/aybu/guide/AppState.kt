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
class TrustPrompt(val pending: List<PendingDevice>, val onApprove: (List<Approval>) -> Unit)

/** Çekirdek ile arayüz arasındaki durum. Tüm alanlar ana iş parçacığında değiştirilir. */
class AppState(private val ctx: Context) : EventListener {
    private val main = Handler(Looper.getMainLooper())
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    var fatal by mutableStateOf<String?>(null); private set
    var status by mutableStateOf<ProfileStatus?>(null); private set
    var me by mutableStateOf<Me?>(null); private set
    var busy by mutableStateOf(false); private set
    var notice by mutableStateOf<String?>(null)
    var trustPrompt by mutableStateOf<TrustPrompt?>(null)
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
        me = null
        transfers = TransferLists(emptyList(), emptyList())
        chats = emptyList(); contacts = emptyList(); messages.clear(); openChatId = null; readReceipts = null
        refreshStatus()
    }

    /** Kurulumu baştan almak için kurum adımına dön (yalnız giriş yapılmamışken). */
    fun backToInstitution() { status = status?.copy(step = uniffi.guide_mobile_core.SetupStep.INSTITUTION) }

    // ----------------------------------------------------------------- listeler

    fun refreshAll() {
        refreshTransfers(); refreshChats(); refreshContacts(null); refreshReadReceipts()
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
    fun refreshContacts(query: String?) = launch(false) { contacts = it.directory(query?.ifBlank { null }) }

    // ----------------------------------------------------------------- aktarımlar

    fun accept(id: String) = launch {
        val r = it.acceptTransfer(id, receivedDir.absolutePath)
        remember(id, r.path)
        notice = "Dosya alındı ve doğrulandı: ${File(r.path).name}"
        transfers = it.transfers()
    }

    private fun remember(id: String, path: String) {
        received[id] = path
        prefs.edit().putString(id, path).apply()
    }

    fun transfer(id: String): TransferInfo? =
        transfers.inbox.firstOrNull { it.transferId == id } ?: transfers.outbox.firstOrNull { it.transferId == id }

    fun reject(id: String) = launch { it.rejectTransfer(id); transfers = it.transfers() }
    fun cancel(id: String) = launch { it.cancelTransfer(id); transfers = it.transfers() }

    /** SAF ile seçilen dosyayı uygulama dizinine kopyalar (çekirdek yol ister). */
    suspend fun importUri(uri: Uri): File = withContext(Dispatchers.IO) {
        val name = ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }?.replace('/', '_')?.takeIf { it.isNotBlank() && it != "." && it != ".." } ?: "dosya"
        val dir = File(outgoingDir, System.currentTimeMillis().toString()).apply { mkdirs() }
        val f = File(dir, name)
        ctx.contentResolver.openInputStream(uri)!!.use { i -> f.outputStream().use { o -> i.copyTo(o) } }
        f
    }

    fun sendFile(contact: Contact, uri: Uri) = launch {
        val f = importUri(uri)
        try {
            it.sendFile(contact.deviceId, f.absolutePath, null)
            transfers = it.transfers()
        } catch (e: CoreException.TrustRequired) {
            trustPrompt = TrustPrompt(e.pending) { approvals ->
                val fp = approvals.firstOrNull { a -> a.deviceId == contact.deviceId }?.fingerprint
                launch { c ->
                    c.sendFile(contact.deviceId, f.absolutePath, fp)
                    transfers = c.transfers()
                    contacts = c.directory(null)
                }
            }
        }
    }

    /** Alınan dosyayı kullanıcının seçtiği konuma (SAF) kopyalar. */
    fun export(path: String, dest: Uri) = scope.launch {
        try {
            withContext(Dispatchers.IO) {
                ctx.contentResolver.openOutputStream(dest)!!.use { o -> File(path).inputStream().use { it.copyTo(o) } }
            }
            notice = "Dosya kaydedildi."
        } catch (e: Exception) {
            notice = "Dosya kaydedilemedi: ${e.message}"
        }
    }

    // ----------------------------------------------------------------- mesajlar

    fun openChat(id: String?) {
        openChatId = id
        replyTo = null
        messages.clear()
        if (id != null) launch(false) { messages.addAll(it.openChat(id)); markRead() }
    }

    private fun withTrust(block: suspend (GuideCore, List<Approval>) -> Unit) = launch { c ->
        try {
            block(c, emptyList())
        } catch (e: CoreException.TrustRequired) {
            trustPrompt = TrustPrompt(e.pending) { approvals -> launch { c2 -> block(c2, approvals) } }
        }
    }

    fun sendMessage(text: String) {
        val id = openChatId ?: return
        val reply = replyTo?.messageId
        replyTo = null
        withTrust { c, approvals ->
            c.sendMessage(id, text, reply, approvals)
            reloadChat(c, id)
        }
    }

    fun shareFile(uri: Uri, text: String) {
        val id = openChatId ?: return
        scope.launch {
            val f = importUri(uri)
            withTrust { c, approvals ->
                c.shareFile(id, f.absolutePath, text, approvals)
                reloadChat(c, id)
                transfers = c.transfers()
            }
        }
    }

    private suspend fun reloadChat(c: GuideCore, id: String) {
        if (openChatId == id) {
            val m = c.openChat(id); messages.clear(); messages.addAll(m)
        }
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
                reconnecting = false
                if (e.kind == "transfer.offered") banner = "Yeni dosya geldi"
                refreshTransfers(); if (e.kind.startsWith("message") || e.kind.startsWith("conversation")) refreshChats() }
            is CoreEvent.Reconnecting -> reconnecting = true
            is CoreEvent.MessagesSynced, is CoreEvent.MessageSent, is CoreEvent.ConversationChanged -> {
                reconnecting = false
                if (e is CoreEvent.MessagesSynced && e.newMessages.isNotEmpty() && e.conversations.any { it != openChatId }) {
                    banner = if (e.newMessages.size == 1) "Yeni mesaj" else "${e.newMessages.size} yeni mesaj"
                }
                refreshChats()
                openChatId?.let { id -> launch(false) { c -> val m = c.openChat(id); messages.clear(); messages.addAll(m); markRead() } }
            }
            is CoreEvent.ReceiptsChanged -> if (e.conversationId == openChatId) {
                launch(false) { c -> val m = c.openChat(e.conversationId); messages.clear(); messages.addAll(m) }
            }
            is CoreEvent.SessionEnded -> {
                if (e.error == null) {
                    me = null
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
            is CoreException.Failed -> e.suggestion.ifBlank { e.code }.let { s -> "$s (${e.code})" }
            is CoreException.TrustRequired -> "Parmak izi onayı gerekli."
            is CoreException.NotLoggedIn -> "Önce giriş yapın."
            is CoreException.Invalid -> "Geçersiz girdi: ${e.message}"
        }
    }
}

/** Parmak izini 4'erli öbeklere ayırır. */
fun groupFingerprint(fp: String?): String =
    fp.orEmpty().filter { !it.isWhitespace() }.chunked(4).joinToString(" ")
