package tr.edu.aybu.guide

import java.io.File
import java.nio.file.Files
import java.util.concurrent.Executors
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.guide_mobile_core.Approval
import uniffi.guide_mobile_core.CertState
import uniffi.guide_mobile_core.ChatMessages
import uniffi.guide_mobile_core.CoreEvent
import uniffi.guide_mobile_core.CoreException
import uniffi.guide_mobile_core.ReceivedFile
import uniffi.guide_mobile_core.SetupStep
import uniffi.guide_mobile_core.TransferLists
import uniffi.guide_mobile_core.Trust
import uniffi.guide_mobile_core.TrustReason

class AppStateTest {
    private val dir: File = Files.createTempDirectory("guide").toFile()
    private val prefs = FakePrefs()
    private val core = FakeCore()
    /** Ana iş parçacığının yerine; durum yalnız burada okunur ve yazılır. */
    private val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
    private val state by lazy { AppState(FakeContext(dir, prefs), main) { core } }

    private fun <T> on(block: () -> T): T = runBlocking { withContext(main) { block() } }

    private fun await(what: String, cond: () -> Boolean) {
        val end = System.nanoTime() + 6_000_000_000L
        while (!on(cond)) {
            check(System.nanoTime() < end) { "beklenen olmadı: $what" }
            Thread.sleep(5)
        }
    }

    /** Hiçbir şeyin olmaması gereken yerde kısa bekleme. */
    private fun settle() { Thread.sleep(100); on { } }

    private fun signIn() {
        on { state.start() }
        await("oturum") { state.me != null && state.chatState.loaded && state.transferState.loaded }
    }

    private fun file(name: String) = File(dir, "received").apply { mkdirs() }.let { File(it, name).apply { writeText("x") } }

    @After fun clean() { main.close(); dir.deleteRecursively() }

    @Test fun sendingGoesOnWhileAnAcceptHangs() {
        val gate = CompletableDeferred<Unit>()
        core.accept = { id, _ -> gate.await(); ReceivedFile(id, file("a.pdf").path, true, "DELIVERED", Trust.KNOWN, null) }
        signIn()
        on { state.accept("t1"); state.accept("t1") }
        await("alım başladı") { core.count("accept") == 1 }
        on {
            assertFalse(state.busy)
            state.openChat("c1"); state.drafts["c1"] = "merhaba"; state.sendMessage()
        }
        await("mesaj gitti") { core.count("send merhaba") == 1 && state.drafts["c1"] == null && state.sending.isEmpty() }
        on { assertTrue("t1" in state.activeTransfers); gate.complete(Unit) }
        await("alım bitti") { state.activeTransfers.isEmpty() && state.received["t1"] != null }
        assertEquals(1, core.count("accept"))
    }

    @Test fun aNetworkErrorAtStartIsRetriedAndOpensHome() {
        var tries = 0
        core.local = { throw CoreException.NotLoggedIn() }
        core.restore = { if (tries++ == 0) throw Fake.failed("NETWORK") else Fake.me }
        on { state.start() }
        // Beklerken giriş ekranı kullanılabilir ve neden beklendiğini söyler.
        await("not") { state.sessionNote == AppState.NO_NETWORK }
        on { assertFalse(state.inside); assertFalse(state.busy) }
        await("ana ekran") { state.inside && state.me != null }
        on { assertNull(state.sessionNote) }
    }

    @Test fun comingBackToTheForegroundTriesAtOnce() {
        core.local = { throw CoreException.NotLoggedIn() }
        core.restore = { throw Fake.failed("NETWORK") }
        on { state.start() }
        await("ilk deneme") { state.reconnecting }
        core.restore = { Fake.me }
        val t = System.nanoTime()
        on { state.start() }
        await("oturum") { state.me != null }
        assertTrue(System.nanoTime() - t < 1_500_000_000L)
    }

    @Test fun storedChatsOpenWithoutTheServer() {
        core.local = { Fake.chats(Fake.chat(), failed = 2uL) }
        core.restore = { throw Fake.failed("NETWORK") }
        on { state.start() }
        await("geçmiş") { state.inside && state.reconnecting }
        on {
            assertNull(state.me)
            assertEquals(1, state.chats.size)
            assertEquals(2L, state.failedMessages)
            state.askLogin(); assertFalse(state.inside)
            state.showHistory(); assertTrue(state.inside)
        }
    }

    @Test fun anExpiredDeviceGoesToSignInAndIsNotRetried() {
        core.cert = CertState.EXPIRED
        core.local = { Fake.chats(Fake.chat()) }
        on { state.start() }
        await("giriş ekranı") { state.showLogin }
        settle()
        on { assertFalse(state.inside); assertTrue(state.history) }
        assertEquals(0, core.count("restore"))
    }

    @Test fun signingOutIsNotReportedAsAnEndedSession() {
        signIn()
        // Ön plana dönüşün sorusu yoldayken çıkılır; çekirdek ona "oturum yok" der, çıkış henüz sürer.
        val asked = CompletableDeferred<Unit>()
        val leave = CompletableDeferred<Unit>()
        core.restore = { asked.await(); null }
        core.signOut = { asked.complete(Unit); leave.await() }
        on { state.start() }
        await("soru yolda") { core.count("restore") == 2 }
        on { state.logout() }
        await("çıkış yolda") { core.count("logout") == 1 }
        settle()
        on { leave.complete(Unit) }
        await("çıkıldı") { state.me == null && !state.busy }
        on { assertNull(state.notice); assertFalse(state.reconnecting) }
    }

    @Test fun aFailedChatIsNotAnEmptyChat() {
        val gate = CompletableDeferred<Unit>()
        core.remoteMessages = { gate.await(); throw Fake.failed("NETWORK") }
        signIn()
        on { state.openChat("c1") }
        await("sunucu soruldu") { core.count("openChat") == 1 }
        on { assertEquals(Blank.LOADING, state.messageState.blank()); gate.complete(Unit) }
        await("hata") { state.messageState.loaded }
        on { assertEquals(Blank.FAILED, state.messageState.blank()) }
    }

    @Test fun storedMessagesShowBeforeTheServerAnswers() {
        val gate = CompletableDeferred<Unit>()
        core.localMessages = { ChatMessages(listOf(Fake.message("eski")), false, null) }
        core.remoteMessages = { gate.await(); ChatMessages(listOf(Fake.message("eski"), Fake.message("yeni")), false, null) }
        signIn()
        on { state.openChat("c1") }
        await("yerel") { state.messages.size == 1 }
        gate.complete(Unit)
        await("sunucu") { state.messages.size == 2 }
    }

    @Test fun aReceiptOnlyReadsThePhone() {
        signIn()
        on { state.openChat("c1") }
        await("açıldı") { state.messageState.loaded }
        settle()
        val local = core.count("localMessages"); val chats = core.count("chats"); val transfers = core.count("transfers")
        state.onEvent(CoreEvent.ReceiptsChanged("c1"))
        await("yerel yenileme") { core.count("localMessages") == local + 1 }
        settle()
        assertEquals(1, core.count("openChat"))
        assertEquals(chats, core.count("chats"))
        assertEquals(transfers, core.count("transfers"))
    }

    @Test fun aChangedDeviceIsNotApprovedInBulk() {
        val sent = mutableListOf<List<Approval>>()
        core.send = { ok ->
            sent += ok
            if (ok.isEmpty()) throw CoreException.TrustRequired(listOf(
                Fake.pending(TrustReason.FIRST_MEETING, "yeni"), Fake.pending(TrustReason.KEY_CHANGED, "degisen", trust = Trust.CHANGED),
            ))
            Fake.message("m")
        }
        signIn()
        on { state.openChat("c1"); state.drafts["c1"] = "a"; state.sendMessage() }
        await("soru") { state.trustPrompt != null }
        val p = on { state.trustPrompt!! }
        on { state.approveTrust(p) }
        settle()
        on { assertNotNull(state.trustPrompt); assertEquals(1, sent.size); state.approveTrust(p, setOf("degisen")) }
        await("gönderildi") { sent.size == 2 && state.sending.isEmpty() }
        assertEquals(listOf("iz-yeni", "iz-degisen"), sent[1].map { it.fingerprint })
    }

    @Test fun anUnknownSenderIsAskedAboutBeforeTheDownload() {
        core.incoming = Fake.pending(TrustReason.FIRST_MEETING)
        core.accept = { id, ok -> assertEquals("iz-d1", ok.single().fingerprint); ReceivedFile(id, file("b.pdf").path, true, "DELIVERED", Trust.KNOWN, null) }
        signIn()
        on { state.accept("t1") }
        await("soru") { state.trustPrompt != null }
        assertEquals(0, core.count("accept"))
        on { state.cancelTrust(state.trustPrompt!!); assertTrue(state.activeTransfers.isEmpty()) }
        on { state.accept("t1") }
        await("yeniden soru") { state.trustPrompt != null }
        on { state.approveTrust(state.trustPrompt!!) }
        await("alındı") { state.received["t1"] != null }
        on { assertEquals("Dosya eksiksiz alındı: b.pdf", state.notice) }
    }

    @Test fun questionsWaitForEachOther() {
        core.incoming = Fake.pending(TrustReason.FIRST_MEETING)
        signIn()
        on { state.accept("t1"); state.accept("t2") }
        await("iki soru") { core.count("incomingTrust") == 2 && state.trustPrompt != null }
        settle()
        on {
            val first = state.trustPrompt!!
            state.cancelTrust(first); state.cancelTrust(first)
            assertNotNull(state.trustPrompt)
            assertEquals(1, state.activeTransfers.size)
        }
    }

    @Test fun deletingAReceivedFileLeavesNothing() {
        val f = file("c.pdf")
        prefs.map["t1"] = f.path
        on { assertEquals(f.path, state.received["t1"]); state.deleteReceived("t1") }
        await("silindi") { state.received.isEmpty() }
        assertFalse(f.exists())
        assertTrue(prefs.map.isEmpty())
    }

    @Test fun signingOutDeletesOnlyWhatWasChosen() {
        val f = file("d.pdf")
        prefs.map["t1"] = f.path
        signIn()
        on { state.logout() }
        await("çıkış") { core.count("logout") == 1 && !state.busy }
        on { assertFalse(state.inside); assertEquals(1, state.received.size) }
        assertTrue(f.exists())
        assertEquals(0, core.count("wipe"))
        on { state.logout(wipe = true, files = true) }
        await("silindi") { core.count("wipe false") == 1 && !state.busy }
        assertFalse(f.exists())
        assertTrue(prefs.map.isEmpty())
    }

    @Test fun aStoppedUploadCanBeContinued() {
        core.lists = TransferLists(emptyList(), listOf(Fake.transfer("t1", incoming = false, state = "UPLOADING", resumable = true)))
        signIn()
        on { assertTrue(state.canResume(state.transfer("t1")!!)); state.resume("t1"); assertFalse(state.canResume(state.transfer("t1")!!)) }
        await("sürdürüldü") { core.count("resume t1") == 1 && state.activeTransfers.isEmpty() }
    }

    @Test fun aFailedReenrollmentGoesOnWithANewCode() {
        core.reenroll = { core.step = SetupStep.ENROLL; throw Fake.failed("OTHER_USER") }
        on { state.start() }
        await("oturum") { state.me != null }
        on { state.reenroll("kod", "ben", "parola", "Telefon") }
        await("kayıt adımı") { state.status?.step == SetupStep.ENROLL && !state.busy }
        on { assertFalse(state.inside); assertTrue(state.otherUser); assertEquals("öneri-OTHER_USER", state.notice); state.eraseOtherUser() }
        await("silindi") { core.count("wipe true") == 1 && !state.otherUser }
    }

    @Test fun waitingForApprovalCanBeGivenUp() {
        core.step = SetupStep.AWAITING
        on { state.start() }
        await("bekliyor") { state.status?.step == SetupStep.AWAITING }
        on { state.cancelEnrollment() }
        await("vazgeçildi") { state.status?.step == SetupStep.ENROLL && !state.busy }
    }

    @Test fun nothingOfTheOldSessionStays() {
        val gate = CompletableDeferred<Unit>()
        core.incoming = Fake.pending(TrustReason.FIRST_MEETING)
        core.localMessages = { gate.await(); ChatMessages(listOf(Fake.message("gec")), false, null) }
        signIn()
        on { state.accept("t1"); state.openChat("c1"); state.drafts["c1"] = "taslak" }
        await("soru") { state.trustPrompt != null }
        state.onEvent(CoreEvent.SessionEnded(null, null))
        await("kapandı") { state.me == null }
        gate.complete(Unit)
        settle()
        on {
            assertNull(state.trustPrompt); assertTrue(state.activeTransfers.isEmpty()); assertTrue(state.messages.isEmpty())
            assertTrue(state.drafts.isEmpty()); assertFalse(state.inside)
        }
    }
}
