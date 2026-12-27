package tr.edu.aybu.guide

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.util.UUID
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.guide_mobile_core.Approval
import uniffi.guide_mobile_core.CertState
import uniffi.guide_mobile_core.Chat
import uniffi.guide_mobile_core.ChatList
import uniffi.guide_mobile_core.Contact
import uniffi.guide_mobile_core.CoreEvent
import uniffi.guide_mobile_core.CoreException
import uniffi.guide_mobile_core.Direction
import uniffi.guide_mobile_core.EnrollmentPoll
import uniffi.guide_mobile_core.EventListener
import uniffi.guide_mobile_core.GuideCore
import uniffi.guide_mobile_core.GuideCoreInterface
import uniffi.guide_mobile_core.Me
import uniffi.guide_mobile_core.Message
import uniffi.guide_mobile_core.PendingDevice
import uniffi.guide_mobile_core.ProfileStatus
import uniffi.guide_mobile_core.ReadReceipts
import uniffi.guide_mobile_core.SetupStep
import uniffi.guide_mobile_core.SyncProblem
import uniffi.guide_mobile_core.TransferInfo
import uniffi.guide_mobile_core.TransferLists
import uniffi.guide_mobile_core.Trust
import uniffi.guide_mobile_core.TrustReason

/** İlerleme: (tamamlanan, toplam, evre). */
data class Progress(val done: Long, val total: Long, val phase: String)

/** Kullanıcıya gösterilip onay beklenen parmak izleri; onaylanırsa [onApprove] aynı izlerle işi sürdürür. */
class TrustPrompt(
    val pending: List<PendingDevice>, val use: TrustUse, val onCancel: () -> Unit, val onApprove: (List<Approval>) -> Unit,
)

/** Çekirdek ile arayüz arasındaki durum. Tüm alanlar ana iş parçacığında değiştirilir. Testler [openCore] ile sahte çekirdek verir. */
class AppState(
    private val ctx: Context,
    main: CoroutineDispatcher = Dispatchers.Main,
    openCore: (EventListener) -> GuideCoreInterface = {
        GuideCore(ctx.filesDir.absolutePath, PROFILE, KeystoreSecretStore(ctx.filesDir, PROFILE), it)
    },
) : EventListener {
    private val scope = CoroutineScope(SupervisorJob() + main)

    var fatal by mutableStateOf<String?>(null); private set
    var status by mutableStateOf<ProfileStatus?>(null); private set
    var me by mutableStateOf<Me?>(null); private set
    /** Telefondaki sohbetler okunabiliyor: oturum açık ya da çıkış yapılmamış ve henüz bağlantı yok. */
    var history by mutableStateOf(false); private set
    /** Geçmiş okunabildiği halde giriş ekranı istendi (kullanıcı istedi ya da cihaz kaydı bitti). */
    var showLogin by mutableStateOf(false); private set
    /** Giriş ekranında parola alanının üstünde duran satır: oturum neden sürdürülemiyor. */
    var sessionNote by mutableStateOf<String?>(null); private set
    /**
     * Süren kurulum ve giriş işleri. Aktarımlar ve sohbetler buna girmez, kendi kümeleri var. Sayaçtır: üst üste
     * binen iki iş birbirinin göstergesini kapatmaz.
     */
    private var busyJobs by mutableIntStateOf(0)
    val busy: Boolean get() = busyJobs > 0
    var notice by mutableStateOf<String?>(null)
    /** Yanıt bekleyen sorular; biri açıkken gelen sıraya girer. */
    private val prompts = mutableStateListOf<TrustPrompt>()
    val trustPrompt: TrustPrompt? get() = prompts.firstOrNull()
    var enrollFingerprint by mutableStateOf<String?>(null); private set
    var pollResult by mutableStateOf<EnrollmentPoll?>(null); private set
    /** Telefonda başka bir kullanıcının mesajları duruyor; kayıt, onlar silinene kadar bekler. */
    var otherUser by mutableStateOf(false); private set
    /** Telefondaki mesaj deposu bozuk: okunabilenler kurtarılabilir. */
    var storeDamaged by mutableStateOf(false); private set

    var transfers by mutableStateOf(TransferLists(emptyList(), emptyList())); private set
    var transferState by mutableStateOf(ListState()); private set
    val progress = mutableStateMapOf<String, Progress>()
    /** Alınan, reddedilen ya da sürdürülen aktarımlar; soruları yanıt beklerken de burada dururlar. */
    val activeTransfers = mutableStateListOf<String>()
    val received = mutableStateMapOf<String, String>()
    var chats by mutableStateOf<List<Chat>>(emptyList()); private set
    var chatState by mutableStateOf(ListState()); private set
    var failedMessages by mutableStateOf(0L); private set
    var contacts by mutableStateOf<List<Contact>>(emptyList()); private set
    var contactState by mutableStateOf(ListState()); private set
    var openChatId by mutableStateOf<String?>(null); private set
    var reconnecting by mutableStateOf(false); private set
    /** Ön plandaki üst bildirim (yeni mesaj / dosya). */
    var banner by mutableStateOf<String?>(null)
    var replyTo by mutableStateOf<Message?>(null)
    private val prefs = ctx.getSharedPreferences("received", Context.MODE_PRIVATE)
    val messages = mutableStateListOf<Message>()
    var messageState by mutableStateOf(ListState()); private set
    /** Metin mesajı yolda olan sohbetler (dosyalar girmez). */
    val sending = mutableStateListOf<String>()
    /** Sohbet başına yazılan metin; yalnız gönderim başarılı olunca silinir. */
    val drafts = mutableStateMapOf<String, String>()
    var readReceipts by mutableStateOf<ReadReceipts?>(null); private set
    /** Etkinlik ön planda mı (onResume/onPause); okundu bilgisi yalnız ön plandayken gider. */
    var foreground = false
    /** Oturum bitince artar: geç gelen bir yanıt sonraki kullanıcının ekranını doldurmaz. */
    private var epoch = 0

    /** Oturum açık ya da sunucu yokken telefondaki geçmiş okunuyor. */
    val inside: Boolean get() = me != null || (history && !showLogin)
    /** Kullanıcının kimliği; oturum geri gelmeden de bilinir. */
    val myId: String? get() = me?.userId ?: status?.userId

    private val core: GuideCoreInterface? = try {
        openCore(this)
    } catch (e: CoreException) {
        fatal = describe(e); null
    }

    val receivedDir: File get() = File(ctx.filesDir, "received").apply { mkdirs() }
    private val outgoingDir: File get() = File(ctx.filesDir, "outgoing").apply { mkdirs() }

    init {
        // Önceki çalışmadan kalan şifresiz kopyalar: gönderim ya da onay yarıda kalmış.
        outgoingDir.deleteRecursively()
        prefs.all.forEach { (k, v) -> if (v is String && File(v).exists()) received[k] = v }
    }

    // ----------------------------------------------------------------- yardımcılar

    /** Çekirdek çağrısı; hata bildirim olur. [setup]: kurulum ve giriş işi, meşgul göstergesi yanar. */
    private fun call(setup: Boolean = false, block: suspend (GuideCoreInterface) -> Unit): Job = scope.launch {
        val c = core ?: return@launch
        val e0 = epoch
        if (setup) busyJobs++
        try {
            block(c)
        } catch (e: CoreException) {
            if (epoch == e0) report(e)
        } finally {
            if (setup) busyJobs--
        }
    }

    private fun report(e: CoreException) {
        noteCode(code(e))
        when {
            e is CoreException.NotLoggedIn && me != null -> sessionOver()
            // Eksik olan giriş değil, bağlantıdır.
            e is CoreException.NotLoggedIn && history -> notice = "Kurum sunucusuna bağlanılamadığı için bu işlem şimdi yapılamıyor."
            // Çıkış ya da silme durdurdu.
            code(e) == "CANCELLED" -> {}
            else -> notice = describe(e)
        }
    }

    private fun noteCode(code: String) {
        if (code == "LOCAL_STORE") storeDamaged = true
        if (code == "OTHER_USER") otherUser = true
    }

    private suspend fun refreshStatus() {
        core?.let { status = it.status() }
    }

    /**
     * Bir listenin yenilenmesi. Aynı anda tek istek yolda olur; bu sırada istenen yenilemeler bitince bir kez daha
     * çalışır. Peş peşe gelen olaylar böylece sunucuya tek tek gitmez.
     */
    private inner class Refresh(private val load: suspend (GuideCoreInterface) -> Unit) {
        private var job: Job? = null
        private var again = false

        operator fun invoke() {
            if (job?.isActive == true) { again = true; return }
            job = call { c ->
                do {
                    again = false
                    // Oturum yokken kapalı bir liste hata değildir; oturumu [restore] izler.
                    try { load(c) } catch (e: CoreException.NotLoggedIn) { if (me != null) throw e }
                } while (again)
            }
        }

        fun stop() { job?.cancel(); job = null; again = false }
    }

    // ----------------------------------------------------------------- kurulum ve oturum

    /** Uygulama açılışı ve ön plana dönüş. */
    fun start() = call { c ->
        if (busy) return@call
        val s = c.status()
        // İlk ekrandan önce: geçmiş okunabiliyorsa giriş ekranı bir an görünüp kaybolmasın.
        if (s.step == SetupStep.LOGIN && me == null) loadLocal(c)
        status = s
        when {
            s.step != SetupStep.LOGIN -> {}
            s.certState == CertState.EXPIRED && me == null -> showLogin = true
            else -> restore()
        }
    }

    /** Sunucuya sormadan telefondaki sohbetler. Çıkış yapıldıktan sonra kapalıdır. */
    private suspend fun loadLocal(c: GuideCoreInterface) {
        try {
            val l = c.localChats()
            history = true
            if (me == null || chats.isEmpty()) chats = l.chats
            failedMessages = l.failedMessages.toLong()
        } catch (e: CoreException) {
            history = false
            noteCode(code(e))
        }
    }

    private var restoreJob: Job? = null

    /**
     * Saklı oturumu sürdüren tek döngü (açılış, ön plana dönüş, kopan bağlantı): oturum açılana, reddedilene ya da
     * yeniden sormanın anlamı kalmayana kadar 2-30 saniye arayla dener. Bu sırada telefondaki geçmiş okunur.
     */
    private fun restore(after: Long = 0) {
        val c = core ?: return
        restoreJob?.cancel()
        restoreJob = scope.launch {
            var pause = after
            var tries = 0
            while (true) {
                if (pause > 0) delay(pause)
                try {
                    val m = c.restoreSession()
                    reconnecting = false
                    when {
                        m != null -> signedIn(m)
                        me != null || history -> sessionOver()
                        else -> sessionNote = null
                    }
                    return@launch
                } catch (e: CoreException) {
                    tries++
                    if (!keepTrying(code(e), tries)) {
                        reconnecting = false
                        if (code(e) == "CERT_EXPIRED") me = null
                        if (me == null) { showLogin = true; sessionNote = describe(e) } else report(e)
                        call { refreshStatus() }
                        return@launch
                    }
                    reconnecting = true
                    if (me == null) sessionNote = if (code(e) == "NETWORK") NO_NETWORK else describe(e)
                }
                pause = nextPause(pause)
            }
        }
    }

    private fun signedIn(m: Me) {
        me = m; history = true; showLogin = false; sessionNote = null; reconnecting = false
        call { refreshStatus() }
        refreshAll()
        if (openChatId != null) loadMessages()
    }

    private fun sessionOver() {
        clearSession()
        notice = "Oturum sona erdi; yeniden giriş yapın."
        call { refreshStatus() }
    }

    fun askLogin() { showLogin = true }

    /** Giriş ekranından telefondaki sohbetlere dönüş. */
    fun showHistory() {
        showLogin = false
        if (status?.certState != CertState.EXPIRED) restore()
    }

    fun configure(edgeUrl: String, caPem: String) = call(setup = true) { status = it.configure(edgeUrl.trim(), caPem) }

    fun enroll(code: String, user: String, password: String, deviceName: String) = call(setup = true) {
        pollResult = null; otherUser = false
        enrollFingerprint = it.enroll(code, user, password, deviceName).deviceFingerprint
        refreshStatus()
    }

    /**
     * Yalnız kullanıcı onayladıktan sonra çağrılır: çekirdek eski anahtarları, sunucu kodu değerlendirmeden siler.
     * Bu yüzden başarısızlıktan sonra adım ENROLL olabilir; sihirbaz oradan yeni kodla sürer.
     */
    fun reenroll(code: String, user: String, password: String, deviceName: String) = call(setup = true) {
        restoreJob?.cancel()
        reconnecting = false
        pollResult = null; otherUser = false
        try {
            enrollFingerprint = it.reenroll(code, user, password, deviceName).deviceFingerprint
        } catch (e: CoreException) {
            // Oturum bilgisi temizlenmeden bildirilir: aşağıdaki temizlik geç yanıtları susturur.
            report(e)
        }
        refreshStatus()
        if (status?.step != SetupStep.LOGIN) clearSession() else restore(after = 2_000)
    }

    /** Onay bekleyen kayıttan vazgeçer; yalnız bu telefon unutur, isteği yönetici de reddetmelidir. */
    fun cancelEnrollment() = call(setup = true) {
        status = it.cancelEnrollment()
        pollResult = null; enrollFingerprint = null
    }

    /** Önceki kullanıcının mesajları yeni kaydı engelliyor; onayladığı cihazlar da yeni kullanıcının değildir. */
    fun eraseOtherUser() = call(setup = true) {
        it.wipeLocalMessages(true)
        otherUser = false
        notice = "Mesajlar silindi. Kayda devam edebilirsiniz."
    }

    fun dismissOtherUser() { otherUser = false }

    fun poll() = call(setup = true) {
        pollResult = it.pollEnrollment()
        refreshStatus()
    }

    private var pollJob: Job? = null
    fun startPolling() {
        if (pollJob?.isActive == true) return
        pollJob = scope.launch {
            while (isActive && status?.step == SetupStep.AWAITING) {
                call { c -> pollResult = c.pollEnrollment(); refreshStatus() }.join()
                if (pollResult == EnrollmentPoll.REJECTED) break
                delay(5_000)
            }
        }
    }

    /** Elle giriş, sürdürme döngüsünü durdurur; bağlantı yüzünden olmazsa döngü kaldığı yerden sürer. */
    fun login(user: String, password: String) = call(setup = true) { c ->
        restoreJob?.cancel()
        reconnecting = false; sessionNote = null
        try {
            val m = c.login(user, password)
            // Ekranda başka bir kullanıcının geçmişi duruyor olabilir.
            if (myId != null && myId != m.userId) clearSession()
            signedIn(m)
        } catch (e: CoreException) {
            if (code(e) == "NETWORK") restore(after = 2_000)
            report(e)
            refreshStatus()
        }
    }

    /**
     * [wipe]: telefondaki mesajlar da silinir, onaylı cihazlar kalır. [files]: alınan dosyalar da silinir.
     * Çekirdek hata verse de ekran kapanır.
     */
    fun logout(wipe: Boolean = false, files: Boolean = false) = call(setup = true) { c ->
        // Yoldaki soru "oturum yok" yanıtını alır; bu, kullanıcının az önce istediği şeydir.
        restoreJob?.cancel()
        val error = try { c.logout(); null } catch (e: CoreException) { e }
        clearSession()
        error?.let { report(it) }
        if (files) deleteReceived(receivedDir)
        if (wipe) {
            try { c.wipeLocalMessages(false) } catch (e: CoreException) { report(e) }
        }
        refreshStatus()
    }

    private fun clearSession() {
        epoch++
        restoreJob?.cancel()
        listOf(loadTransfers, loadChats, loadContacts, loadReadReceipts, loadMessages).forEach { it.stop() }
        me = null; history = false; showLogin = false; sessionNote = null; reconnecting = false
        prompts.toList().also { prompts.clear() }.forEach { it.onCancel() }
        transfers = TransferLists(emptyList(), emptyList()); transferState = ListState()
        progress.clear(); activeTransfers.clear(); awaited.clear()
        chats = emptyList(); chatState = ListState(); failedMessages = 0
        contacts = emptyList(); contactState = ListState(); readReceipts = null
        openChatId = null; messages.clear(); messageState = ListState(); replyTo = null
        sending.clear(); drafts.clear()
    }

    /** Yalnız kullanıcı isteyince: okunabilen mesajları korur, bozuk dosyayı kenara koyar. */
    fun recoverStore() = call { c ->
        val r = c.recoverLocalStore()
        storeDamaged = false
        notice = if (r.skipped == 0uL) "Mesajlar kurtarıldı." else "${r.kept} kayıt kurtarıldı, ${r.skipped} kayıt okunamadı."
        loadLocal(c)
        loadChats()
        if (openChatId != null) loadMessages()
    }

    /** Kurulumu baştan almak için kurum adımına dön (yalnız giriş yapılmamışken). */
    fun backToInstitution() { status = status?.copy(step = SetupStep.INSTITUTION) }

    // ----------------------------------------------------------------- listeler

    private val loadTransfers = Refresh { c ->
        if (me == null) return@Refresh
        transferState = try {
            transfers = c.transfers()
            reconnecting = false
            // Edge olayı gönderen cihaza da yollar; yalnız alıcıya haber verilir.
            if (transfers.inbox.any { it.transferId in awaited && it.state == "QUEUED" }) banner = "Yeni dosya geldi"
            awaited.clear()
            ListState(loaded = true)
        } catch (e: CoreException.Failed) {
            ListState(loaded = true, problem = describe(e))
        }
    }

    /** Haberi gelen, listede henüz görülmeyen dosyalar. */
    private val awaited = mutableSetOf<String>()

    /** Önce telefondakiler, sonra sunucu: yanıt vermeyen sunucudan vazgeçmek yarım dakika sürebilir. */
    private val loadChats = Refresh { c ->
        if (chats.isEmpty()) loadLocal(c)
        try {
            val l: ChatList = c.chats()
            chats = l.chats
            failedMessages = l.failedMessages.toLong()
            chatState = listState(l.stale, l.problem)
        } catch (e: CoreException.Failed) {
            noteCode(e.code)
            chatState = ListState(loaded = true, problem = describe(e))
        }
    }

    /** Dizinin tamamı; arama ekranda, bu liste üzerinde yapılır. */
    private val loadContacts = Refresh { c ->
        if (me == null) return@Refresh
        contactState = try {
            contacts = c.directory(null)
            ListState(loaded = true)
        } catch (e: CoreException.Failed) {
            ListState(loaded = true, problem = describe(e))
        }
    }

    private val loadReadReceipts = Refresh { c ->
        if (me == null) return@Refresh
        try { readReceipts = c.readReceipts() } catch (_: CoreException.Failed) {}
    }

    private fun listState(stale: Boolean, problem: SyncProblem?): ListState {
        problem?.let { noteCode(it.code) }
        return ListState(loaded = true, problem = problem?.suggestion ?: if (stale) OFFLINE else null)
    }

    fun refreshAll() {
        refreshTransfers(); refreshChats(); refreshContacts(); refreshReadReceipts()
    }

    fun refreshTransfers() = loadTransfers()
    fun refreshChats() = loadChats()
    fun refreshMessages() = loadMessages()
    fun refreshContacts() = loadContacts()
    fun refreshReadReceipts() = loadReadReceipts()

    fun setReadReceipts(on: Boolean) = call { readReceipts = it.setReadReceipts(on) }

    /**
     * mark_read noktası: sohbet ekranda ve uygulama ön planda. Çekirdek yalnız yeni gelen mesaj
     * varsa ve kurum politikası ile kullanıcı tercihi açıksa bildirir.
     */
    fun markRead() {
        val id = openChatId ?: return
        if (!foreground || me == null) return
        call { c -> try { c.markChatRead(id) } catch (_: CoreException.Failed) {} }
    }

    // ----------------------------------------------------------------- aktarımlar

    /** Aynı aktarım iki kez işlenmez; öteki aktarımları ve sohbetleri bekletmez. */
    private fun begin(id: String): Boolean = id !in activeTransfers && activeTransfers.add(id)

    /**
     * Yarım kalan indirmeyi de sürdürür. Hiç onaylanmamış gönderen, indirmeden önce bir kez sorulur; onay cihazı
     * kalıcı olarak onaylar.
     */
    fun accept(id: String) {
        if (!begin(id)) return
        attempt(TrustUse.RECEIVE, onDone = { activeTransfers.remove(id); progress.remove(id); refreshTransfers() }) { c, approvals ->
            // Buradaki hata alımı durdurur: gönderen yalnız açık bir null yanıtla onaylı sayılır.
            if (approvals.isEmpty()) c.incomingTrust(id)?.let { throw CoreException.TrustRequired(listOf(it)) }
            val r = c.acceptTransfer(id, receivedDir.absolutePath, approvals)
            remember(id, r.path)
            notice = listOfNotNull("Dosya eksiksiz alındı: ${File(r.path).name}", r.warning).joinToString("\n")
            if (approvals.isNotEmpty()) trustChanged(c)
        }
    }

    private fun remember(id: String, path: String) {
        // Aynı adlı eski dosya silinmiş olabilir; onun aktarımı bu dosyayı açmamalı.
        forget { it.key != id && it.value == path }
        received[id] = path
        prefs.edit().putString(id, path).apply()
    }

    private fun forget(which: (Map.Entry<String, String>) -> Boolean) {
        val ids = received.entries.filter(which).map { it.key }
        if (ids.isEmpty()) return
        val edit = prefs.edit()
        ids.forEach { received.remove(it); edit.remove(it) }
        edit.apply()
    }

    /** "Telefondan sil": dosya ve kaydı birlikte gider. */
    fun deleteReceived(id: String) {
        val path = received[id] ?: return
        scope.launch { if (deleteReceived(File(path))) notice = "Dosya telefondan silindi." }
    }

    /** Dosyayı ya da bütün dizini siler; silinemeyen dosyanın kaydı kalır. */
    private suspend fun deleteReceived(what: File): Boolean {
        val gone = withContext(Dispatchers.IO) { what.deleteRecursively() }
        forget { !File(it.value).exists() }
        if (!gone) notice = "Alınan dosya silinemedi. Yeniden deneyin."
        return gone
    }

    fun transfer(id: String): TransferInfo? =
        transfers.inbox.firstOrNull { it.transferId == id } ?: transfers.outbox.firstOrNull { it.transferId == id }

    fun reject(id: String) {
        if (!begin(id)) return
        call { c -> try { c.rejectTransfer(id) } finally { activeTransfers.remove(id); refreshTransfers() } }
    }

    /** Süren bir "Devam et" bunu bekletmez: kullanıcının iptali önceliklidir. */
    fun cancel(id: String) = call { it.cancelTransfer(id); progress.remove(id); refreshTransfers() }

    /** Duran yükleme. Bağlantı gelince kendiliğinden de sürer; düğme yalnız beklemeden başlatır. */
    fun canResume(t: TransferInfo): Boolean = me != null && t.resumable && !t.terminal &&
        t.direction == Direction.OUTGOING && progress[t.transferId] == null && t.transferId !in activeTransfers

    fun resume(id: String) {
        if (!begin(id)) return
        call { c -> try { c.resumeTransfer(id) } finally { activeTransfers.remove(id); refreshTransfers() } }
    }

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
     * Gönderim ya da alım ([use]): parmak izi onayı gerekirse sorar ve onaylanan izlerle yeniden dener. [onDone] iş bitince
     * (başarı, hata ya da vazgeçme) bir kez çağrılır; onay beklerken çağrılmaz.
     */
    private fun attempt(
        use: TrustUse, approvals: List<Approval> = emptyList(), onDone: () -> Unit = {},
        block: suspend (GuideCoreInterface, List<Approval>) -> Unit,
    ): Job = call { c ->
        val e0 = epoch
        var waiting = false
        try {
            block(c, approvals)
        } catch (e: CoreException.TrustRequired) {
            if (epoch == e0) {
                waiting = true
                prompts.add(TrustPrompt(e.pending, use, onDone) { more -> attempt(use, approvals + more, onDone, block) })
            }
        } finally {
            if (!waiting) onDone()
        }
    }

    /**
     * [p]: ekrandaki soru; kapanırken gelen ikinci dokunuş sıradakini yanıtlamaz. [ticked]: kullanıcının tek tek
     * onayladığı değişmiş cihazlar; hepsi işaretli değilse hiçbir şey olmaz.
     */
    fun approveTrust(p: TrustPrompt, ticked: Set<String> = emptySet()) {
        if (p !== trustPrompt) return
        val ok = approvals(p.pending, ticked) ?: return
        prompts.removeAt(0)
        p.onApprove(ok)
    }

    fun cancelTrust(p: TrustPrompt) {
        if (p !== trustPrompt) return
        prompts.removeAt(0)
        p.onCancel()
    }

    /** Kişi kartındaki "Karşılaştırdım, doğrula": hiçbir şey göndermeden onay. */
    fun confirm(contact: Contact) = call { confirm(it, contact, listOf(Approval(contact.deviceId, contact.fingerprint))) }

    private suspend fun confirm(c: GuideCoreInterface, contact: Contact, ok: List<Approval>) {
        c.confirmDevices(ok)
        notice = "${contact.displayName} doğrulandı"
        trustChanged(c)
    }

    /** Mesajdaki uyarıya dokunuldu: gönderen cihaz hâlâ onay bekliyorsa sorar, beklemiyorsa nedenini söyler. */
    fun review(m: Message) = call { c ->
        val d = c.chatTrust(m.conversationId).firstOrNull { it.contact.deviceId == m.senderDeviceId }
        when {
            // Gruba yeni katılmış olsa da burada yalnız cihazı onaylanır; üyeliği sonraki gönderim sorar.
            d != null && d.contact.trust != Trust.KNOWN ->
                ask(if (d.reason == TrustReason.NEW_GROUP_MEMBER) d.copy(reason = TrustReason.FIRST_MEETING) else d)
            m.senderTrust == Trust.CHANGED -> notice = "Bu mesaj, onayladığınızdan farklı bir anahtarla gelmişti."
            else -> notice = "Bu cihaz için bekleyen onay yok."
        }
    }

    private fun ask(d: PendingDevice) {
        prompts.add(TrustPrompt(listOf(d), TrustUse.REVIEW, {}) { ok ->
            call { confirm(it, d.contact, ok) }
        })
    }

    /** Rozetler, dosya satırları ve açık sohbet yeni durumu gösterir. */
    private suspend fun trustChanged(c: GuideCoreInterface) {
        refreshContacts(); refreshTransfers()
        openChatId?.let { showLocal(c, it) }
    }

    /** Seçilen dosyanın şifresiz kopyasıyla gönderim; kopya iş bitince silinir. */
    private fun withCopy(uri: Uri, onDone: () -> Unit = {}, block: suspend (GuideCoreInterface, File, List<Approval>) -> Unit) = call {
        val f = importUri(uri) ?: return@call onDone()
        attempt(TrustUse.SEND, onDone = { f.parentFile?.deleteRecursively(); onDone() }) { c, approvals -> block(c, f, approvals) }
    }

    /** [deviceId] seçici açıkken kaybolmuşsa (null) dosya sessizce düşmez. */
    fun sendFile(deviceId: String?, uri: Uri) {
        if (deviceId == null) { notice = "Alıcı seçimi kayboldu, yeniden seçin."; return }
        withCopy(uri, onDone = ::refreshTransfers) { c, f, approvals ->
            c.sendFile(deviceId, f.absolutePath, approvals.lastOrNull { it.deviceId == deviceId }?.fingerprint)
            notice = "Yüklendi: ${f.name}. Alıcının kabul etmesi bekleniyor."
            if (approvals.isNotEmpty()) refreshContacts()
        }
    }

    // ----------------------------------------------------------------- mesajlar

    fun openChat(id: String?) {
        openChatId = id
        replyTo = null
        messages.clear(); messageState = ListState()
        loadMessages.stop()
        if (id != null) loadMessages()
    }

    /** Açık sohbet: önce telefondakiler, sonra sunucuyla eşitleme. */
    private val loadMessages: Refresh = Refresh { c ->
        val id = openChatId ?: return@Refresh
        if (messages.isEmpty()) showLocal(c, id)
        try {
            val r = c.openChat(id)
            if (openChatId != id) return@Refresh
            show(r.messages)
            messageState = listState(r.stale, r.problem)
        } catch (e: CoreException.Failed) {
            noteCode(e.code)
            if (openChatId == id) messageState = ListState(loaded = true, problem = describe(e))
        }
        markRead()
    }

    /** Yanıt gelene kadar başka sohbete geçilmiş olabilir: yalnız hâlâ açık olan sohbetin mesajları gösterilir. */
    private suspend fun showLocal(c: GuideCoreInterface, id: String) {
        val m = try { c.localMessages(id).messages } catch (e: CoreException.Failed) { noteCode(e.code); return }
        if (openChatId == id) show(m)
    }

    private fun show(list: List<Message>) { messages.clear(); messages.addAll(list) }

    fun sendMessage() {
        val id = openChatId ?: return
        if (id in sending) return
        sending.add(id)
        val text = drafts[id].orEmpty()
        val reply = replyTo
        attempt(TrustUse.SEND, onDone = { sending.remove(id) }) { c, approvals ->
            c.sendMessage(id, text.trim(), reply?.messageId, approvals)
            // Taslak ve yanıt, gönderim sürerken değiştirilmediyse kapanır.
            if (drafts[id] == text) drafts.remove(id)
            if (replyTo?.messageId == reply?.messageId) replyTo = null
            sent(c, id)
        }
    }

    /**
     * Dosyayı taslaktaki metinle paylaşır. Metin hemen taslaktan çıkar, çünkü yükleme sürerken yazışma da sürer;
     * dosya gönderilemezse geri gelir.
     */
    fun shareFile(id: String, uri: Uri) {
        val text = drafts.remove(id).orEmpty()
        val e0 = epoch
        var ok = false
        withCopy(uri, onDone = { if (!ok && epoch == e0 && text.isNotBlank() && drafts[id].isNullOrBlank()) drafts[id] = text }) { c, f, approvals ->
            val r = c.shareFile(id, f.absolutePath, text.trim(), approvals)
            ok = true
            r.missedNote?.let { notice = it }
            sent(c, id)
            refreshTransfers()
        }
    }

    /** Sonraki mesaj eşitlemeyi beklemez: gönderilen, telefondaki kayıttan hemen görünür. */
    private suspend fun sent(c: GuideCoreInterface, id: String) {
        if (openChatId == id) { showLocal(c, id); loadMessages() }
        refreshChats()
    }

    fun createChat(members: List<Contact>, title: String) = call { c ->
        val users = members.map { it.userId }.distinct()
        val chat = if (users.size == 1 && title.isBlank()) c.createDirectChat(users[0]) else c.createGroupChat(title.ifBlank { "Grup" }, users)
        if (chats.none { it.conversationId == chat.conversationId }) chats = listOf(chat) + chats
        openChat(chat.conversationId)
        refreshChats()
    }

    fun leaveChat(id: String) = call { c ->
        c.leaveChat(id)
        if (openChatId == id) openChat(null)
        chats = chats.filter { it.conversationId != id }
        refreshChats()
    }

    // ----------------------------------------------------------------- olaylar (Rust iş parçacığı)

    override fun onEvent(event: CoreEvent) {
        scope.launch { handle(event) }
    }

    private fun handle(e: CoreEvent) {
        when (e) {
            is CoreEvent.TransferProgress -> progress[e.transferId] = Progress(e.done.toLong(), e.total.toLong(), e.phase.name)
            is CoreEvent.TransferState -> { progress.remove(e.transferId); refreshTransfers() }
            // Paylaşımda her cihaz için bir kez gelir; metin aynı olduğu için tek bildirimdir.
            is CoreEvent.SendStarted -> { notice = "Gönderiliyor: ${e.fileName}"; refreshTransfers() }
            is CoreEvent.FileSaved -> { remember(e.transferId, e.path); progress.remove(e.transferId); refreshTransfers() }
            is CoreEvent.ReceiptSent -> refreshTransfers()
            is CoreEvent.ReceiptPending -> notice = "Dosya kaydedildi; teslim bildirimi daha sonra gönderilecek."
            is CoreEvent.ReceiveFailed -> { progress.remove(e.transferId); notice = e.suggestion; refreshTransfers() }
            is CoreEvent.Realtime -> {
                e.transferId?.let { if (e.kind == "transfer.available") awaited.add(it) }
                refreshTransfers()
                if (e.kind.startsWith("message") || e.kind.startsWith("conversation")) refreshChats()
            }
            // Süren her şey durdu; çubuğu bir sonraki ilerleme geri getirir.
            is CoreEvent.Reconnecting -> { reconnecting = true; progress.clear() }
            is CoreEvent.MessagesSynced, is CoreEvent.MessageSent, is CoreEvent.ConversationChanged -> {
                reconnecting = false
                if (e is CoreEvent.MessagesSynced && e.newMessages.isNotEmpty() && e.conversations.any { it != openChatId }) {
                    banner = if (e.newMessages.size == 1) "Yeni mesaj" else "${e.newMessages.size} yeni mesaj"
                }
                refreshChats()
                if (openChatId != null) loadMessages()
            }
            // Teslim ve okundu bilgisi telefonda zaten var; sunucuya gidilmez.
            is CoreEvent.ReceiptsChanged -> if (e.conversationId == openChatId) call { c -> showLocal(c, e.conversationId) }
            is CoreEvent.SessionEnded -> {
                if (e.error == null) {
                    clearSession()
                    call { refreshStatus() }
                } else if (me != null) {
                    // Bağlantı koptu: oturumu (yenileme belirteciyle) yeniden kurmayı dene, kullanıcıyı çıkarma.
                    reconnecting = true; progress.clear()
                    restore(after = 2_000)
                }
            }
            is CoreEvent.BackgroundError -> { noteCode(e.code); notice = e.message }
        }
    }

    companion object {
        const val PROFILE = "default"
        const val NO_NETWORK = "Kurum ağına bağlanılamıyor, yeniden deneniyor."
        const val OFFLINE = "Kurum sunucusuna bağlı değilsiniz. Telefondaki mesajlar gösteriliyor."

        private fun code(e: CoreException): String = (e as? CoreException.Failed)?.code.orEmpty()

        fun describe(e: CoreException): String = when (e) {
            is CoreException.Failed -> e.suggestion.ifBlank { "İşlem tamamlanamadı. Yeniden deneyin." }
            is CoreException.TrustRequired -> "Parmak izi onayı gerekli."
            is CoreException.NotLoggedIn -> "Önce giriş yapın."
            is CoreException.Invalid -> "Geçersiz girdi: ${e.message}"
        }
    }
}
