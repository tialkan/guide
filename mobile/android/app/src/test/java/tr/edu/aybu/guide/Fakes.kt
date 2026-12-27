package tr.edu.aybu.guide

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import java.io.File
import java.lang.reflect.Proxy
import uniffi.guide_mobile_core.Approval
import uniffi.guide_mobile_core.CertState
import uniffi.guide_mobile_core.Chat
import uniffi.guide_mobile_core.ChatList
import uniffi.guide_mobile_core.ChatMember
import uniffi.guide_mobile_core.ChatMessages
import uniffi.guide_mobile_core.Contact
import uniffi.guide_mobile_core.CoreException
import uniffi.guide_mobile_core.Direction
import uniffi.guide_mobile_core.EnrollInfo
import uniffi.guide_mobile_core.EnrollmentPoll
import uniffi.guide_mobile_core.GuideCoreInterface
import uniffi.guide_mobile_core.Me
import uniffi.guide_mobile_core.Message
import uniffi.guide_mobile_core.MessageStatus
import uniffi.guide_mobile_core.PendingDevice
import uniffi.guide_mobile_core.ProfileStatus
import uniffi.guide_mobile_core.ReadReceipts
import uniffi.guide_mobile_core.ReceiptState
import uniffi.guide_mobile_core.ReceivedFile
import uniffi.guide_mobile_core.SetupStep
import uniffi.guide_mobile_core.TransferInfo
import uniffi.guide_mobile_core.TransferLists
import uniffi.guide_mobile_core.Trust
import uniffi.guide_mobile_core.TrustReason

/** Örnek kayıtlar. */
object Fake {
    val me = Me("ben", "ben", "Ben", "cihazim")
    fun failed(code: String) = CoreException.Failed(code, code, "öneri-$code")

    fun status(step: SetupStep = SetupStep.LOGIN, cert: CertState? = CertState.VALID) =
        ProfileStatus(step, "https://guide.test", "ben", "cihazim", "iz-cihazim", false, "ben", "2027-01-05T10:00:00Z", cert, "test", false)

    fun contact(device: String = "d1", user: String = "ayse", trust: Trust = Trust.NEW) =
        Contact(user, if (user == "ayse") "Ayşe" else user, device, "Ayşe iPad", "iz-$device", trust)

    fun pending(
        reason: TrustReason, device: String = "d1", user: String = "ayse", trust: Trust = Trust.NEW,
        storedName: String? = null, newMember: Boolean = false,
    ) = PendingDevice(contact(device, user, trust), reason, null, storedName, 0uL, newMember)

    fun transfer(
        id: String, incoming: Boolean = true, state: String = "QUEUED", terminal: Boolean = false, reason: String? = null,
        senderTrust: Trust? = null, receipt: ReceiptState? = null, resumable: Boolean = false,
    ) = TransferInfo(
        id, if (incoming) Direction.INCOMING else Direction.OUTGOING, state, terminal, 10uL, "2026-12-16T10:00:00Z", "2099-01-01T10:00:00Z",
        reason, "ayse", "d1", "ben", "cihazim", "rapor.pdf", "Ayşe", senderTrust, receipt, resumable,
    )

    fun message(id: String, chat: String = "c1", text: String = id) = Message(
        id, chat, "ayse", "d1", "2026-12-16T10:00:00Z", "2026-12-16T10:00:00Z", "2026-12-16T10:00:00Z", null, text, null,
        emptyList(), false, Trust.KNOWN, 0uL, 0uL, 0uL, 0uL, false, MessageStatus.SENT,
    )

    fun chat(id: String = "c1") = Chat(id, false, null, listOf(ChatMember("ayse", "Ayşe", false)), 1uL, null, 0uL, null)
    fun chats(vararg c: Chat, failed: ULong = 0uL) = ChatList(c.toList(), false, null, failed)
}

/** Kullanılmayan her çağrı hata verir. */
private val unused = Proxy.newProxyInstance(GuideCoreInterface::class.java.classLoader, arrayOf(GuideCoreInterface::class.java)) { _, m, _ ->
    throw UnsupportedOperationException(m.name)
} as GuideCoreInterface

/** Yanıtları alanlardan gelen sahte çekirdek; [calls] çağrı adlarını sırayla tutar. */
class FakeCore : GuideCoreInterface by unused {
    val calls = java.util.concurrent.CopyOnWriteArrayList<String>()
    fun count(name: String) = calls.count { it == name || it.startsWith("$name ") }

    @Volatile var step = SetupStep.LOGIN
    @Volatile var cert = CertState.VALID
    var restore: suspend () -> Me? = { Fake.me }
    var signOut: suspend () -> Unit = {}
    var local: suspend () -> ChatList = { Fake.chats() }
    var remote: suspend () -> ChatList = { Fake.chats() }
    var localMessages: suspend () -> ChatMessages = { ChatMessages(emptyList(), false, null) }
    var remoteMessages: suspend () -> ChatMessages = { ChatMessages(emptyList(), false, null) }
    var lists = TransferLists(emptyList(), emptyList())
    var accept: suspend (String, List<Approval>) -> ReceivedFile = { id, _ -> ReceivedFile(id, "/yok/$id", true, "DELIVERED", Trust.KNOWN, null) }
    var incoming: PendingDevice? = null
    var send: suspend (List<Approval>) -> Message = { Fake.message("m-yeni") }
    var reenroll: suspend () -> EnrollInfo = { step = SetupStep.AWAITING; EnrollInfo("yeni", "PENDING", "iz-yeni") }

    override suspend fun status(): ProfileStatus = Fake.status(step, cert)
    override suspend fun restoreSession(): Me? { calls += "restore"; return restore() }
    override suspend fun login(username: String, password: String): Me { calls += "login"; return Fake.me }
    override suspend fun logout() { calls += "logout"; signOut() }
    override suspend fun wipeLocalMessages(forgetDevices: Boolean) { calls += "wipe $forgetDevices" }
    override suspend fun reenroll(code: String, username: String, password: String, deviceName: String): EnrollInfo { calls += "reenroll"; return reenroll() }
    override suspend fun cancelEnrollment(): ProfileStatus { calls += "cancelEnrollment"; step = SetupStep.ENROLL; return status() }
    override suspend fun pollEnrollment(): EnrollmentPoll = EnrollmentPoll.PENDING
    override suspend fun localChats(): ChatList { calls += "localChats"; return local() }
    override suspend fun chats(): ChatList { calls += "chats"; return remote() }
    override suspend fun localMessages(conversationId: String): ChatMessages { calls += "localMessages"; return localMessages() }
    override suspend fun openChat(conversationId: String): ChatMessages { calls += "openChat"; return remoteMessages() }
    override suspend fun transfers(): TransferLists { calls += "transfers"; return lists }
    override suspend fun directory(query: String?): List<Contact> = listOf(Fake.contact())
    override suspend fun readReceipts(): ReadReceipts = ReadReceipts(true, true)
    override suspend fun markChatRead(conversationId: String): Boolean = false
    override suspend fun incomingTrust(transferId: String): PendingDevice? { calls += "incomingTrust"; return incoming }
    override suspend fun acceptTransfer(transferId: String, destDir: String, approvals: List<Approval>): ReceivedFile { calls += "accept $transferId"; return accept(transferId, approvals) }
    override suspend fun resumeTransfer(transferId: String): TransferInfo { calls += "resume $transferId"; return Fake.transfer(transferId, incoming = false) }
    override suspend fun sendMessage(conversationId: String, text: String, replyTo: String?, approvals: List<Approval>): Message { calls += "send $text"; return send(approvals) }
}

/** Bellekteki tercihler. */
class FakePrefs(val map: MutableMap<String, String> = java.util.concurrent.ConcurrentHashMap()) : SharedPreferences {
    override fun getAll(): MutableMap<String, *> = HashMap(map)
    override fun getString(key: String?, defValue: String?): String? = map[key] ?: defValue
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
    override fun getInt(key: String?, defValue: Int): Int = defValue
    override fun getLong(key: String?, defValue: Long): Long = defValue
    override fun getFloat(key: String?, defValue: Float): Float = defValue
    override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
    override fun contains(key: String?): Boolean = map.containsKey(key)
    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
        override fun putString(key: String?, value: String?) = apply { map[key!!] = value!! }
        override fun remove(key: String?) = apply { map.remove(key) }
        override fun clear() = apply { map.clear() }
        override fun putStringSet(key: String?, values: MutableSet<String>?) = this
        override fun putInt(key: String?, value: Int) = this
        override fun putLong(key: String?, value: Long) = this
        override fun putFloat(key: String?, value: Float) = this
        override fun putBoolean(key: String?, value: Boolean) = this
        override fun commit(): Boolean = true
        override fun apply() {}
    }
}

class FakeContext(private val dir: File, private val prefs: FakePrefs) : ContextWrapper(null) {
    override fun getFilesDir(): File = dir
    override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = prefs
    override fun getApplicationContext(): Context = this
}
