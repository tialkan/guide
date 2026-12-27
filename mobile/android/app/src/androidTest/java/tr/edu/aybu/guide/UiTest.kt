package tr.edu.aybu.guide

import android.content.ContextWrapper
import android.content.SharedPreferences
import android.net.Uri
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.core.app.ActivityOptionsCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.lang.reflect.Proxy
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import tr.edu.aybu.guide.ui.ContactSheet
import tr.edu.aybu.guide.ui.GuideRoot
import tr.edu.aybu.guide.ui.GuideTheme
import uniffi.guide_mobile_core.CertState
import uniffi.guide_mobile_core.Chat
import uniffi.guide_mobile_core.ChatList
import uniffi.guide_mobile_core.ChatMember
import uniffi.guide_mobile_core.ChatMessages
import uniffi.guide_mobile_core.Contact
import uniffi.guide_mobile_core.CoreException
import uniffi.guide_mobile_core.Direction
import uniffi.guide_mobile_core.EnrollInfo
import uniffi.guide_mobile_core.GuideCoreInterface
import uniffi.guide_mobile_core.Me
import uniffi.guide_mobile_core.ProfileStatus
import uniffi.guide_mobile_core.ReadReceipts
import uniffi.guide_mobile_core.SetupStep
import uniffi.guide_mobile_core.TransferInfo
import uniffi.guide_mobile_core.TransferLists
import uniffi.guide_mobile_core.Trust

private val unused = Proxy.newProxyInstance(GuideCoreInterface::class.java.classLoader, arrayOf(GuideCoreInterface::class.java)) { _, m, _ ->
    throw UnsupportedOperationException(m.name)
} as GuideCoreInterface

private class UiCore : GuideCoreInterface by unused {
    val calls = CopyOnWriteArrayList<String>()
    @Volatile var signedIn = true

    override suspend fun status() =
        ProfileStatus(SetupStep.LOGIN, "https://guide.test", "ben", "cihazim", "iz", false, "ben", null, CertState.VALID, "test", false)
    override suspend fun restoreSession(): Me? = if (signedIn) Me("ben", "ben", "Ben", "cihazim") else null
    override suspend fun localChats(): ChatList = if (signedIn) chats() else throw CoreException.NotLoggedIn()
    override suspend fun chats() = ChatList(listOf(Chat("c1", true, "Proje", listOf(ChatMember("ayse", "Ayşe", true)), 1uL, null, 0uL, null)), false, null, 0uL)
    override suspend fun localMessages(conversationId: String) = ChatMessages(emptyList(), true, null)
    override suspend fun openChat(conversationId: String): ChatMessages = throw CoreException.Failed("NETWORK", "ağ", "Bağlantı kurulamadı.")
    override suspend fun transfers() = TransferLists(emptyList(), emptyList())
    override suspend fun directory(query: String?) = listOf(
        Contact("ayse", "Ayşe", "d1", "Ayşe iPad", "iz-d1", Trust.KNOWN), Contact("bora", "Bora", "d2", "Bora Pixel", "iz-d2", Trust.KNOWN),
    )
    override suspend fun readReceipts() = ReadReceipts(true, true)
    override suspend fun markChatRead(conversationId: String) = false
    override suspend fun reenroll(code: String, username: String, password: String, deviceName: String): EnrollInfo { calls += "reenroll"; return EnrollInfo("yeni", "PENDING", "iz") }
    override suspend fun sendFile(deviceId: String, path: String, approvedFingerprint: String?): TransferInfo {
        calls += "sendFile $deviceId"
        return TransferInfo(
            "t1", Direction.OUTGOING, "UPLOADING", false, 1uL, "2026-12-16T10:00:00Z", "2099-01-01T10:00:00Z", null,
            "ben", "cihazim", "bora", deviceId, "a", null, null, null, false,
        )
    }
}

/** Arayüz testleri: gerçek çekirdek ve telefondaki profil kullanılmaz. */
@RunWith(AndroidJUnit4::class)
class UiTest {
    @get:Rule val rule = createComposeRule()

    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private val dir = File(app.cacheDir, "uitest-${UUID.randomUUID()}").apply { mkdirs() }
    private val core = UiCore()
    private val state = AppState(
        object : ContextWrapper(app) {
            override fun getFilesDir(): File = dir
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = app.getSharedPreferences("uitest", mode)
        },
    ) { core }

    @After fun clean() { dir.deleteRecursively() }

    private fun waitForTag(tag: String) = rule.waitUntil(10_000) { rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty() }

    @Test fun contactsAreCheckboxesInAMultiSelection() {
        state.start()
        rule.setContent { GuideTheme { ContactSheet(state, "Yeni sohbet", multi = true, onDismiss = {}) { _, _ -> } } }
        waitForTag("contact_Ayşe")
        rule.onNodeWithTag("contact_Ayşe").assertIsOff().performClick()
        rule.onNodeWithTag("contact_Ayşe").assertIsOn()
        rule.onNodeWithTag("contact_Bora").assertIsOff()
    }

    @Test fun aSelectedChatSaysSoAndLeavingNamesTheGroup() {
        state.start()
        rule.setContent { GuideTheme { GuideRoot(state) } }
        waitForTag("chat_c1")
        rule.onNodeWithTag("chat_c1").performTouchInput { longClick() }
        rule.onNodeWithTag("chat_c1").assertIsSelected()
        rule.onNodeWithContentDescription("Gruptan ayrıl").performClick()
        rule.onNodeWithTag("leaveNames").assertTextContains("Proje", substring = true)
    }

    @Test fun aFailedChatDoesNotSayItIsEmpty() {
        state.start()
        rule.setContent { GuideTheme { GuideRoot(state) } }
        waitForTag("chat_c1")
        rule.onNodeWithTag("chat_c1").performClick()
        waitForTag("listFailed")
        assertTrue(rule.onAllNodes(hasText("Henüz mesaj yok")).fetchSemanticsNodes().isEmpty())
    }

    @Test fun enrollingAgainAsksFirst() {
        core.signedIn = false
        state.start()
        rule.setContent { GuideTheme { GuideRoot(state) } }
        waitForTag("reenroll")
        rule.onNodeWithTag("reenroll").performScrollTo().performClick()
        waitForTag("reenrollConfirm")
        assertTrue(core.calls.isEmpty())
        rule.onNodeWithTag("reenrollConfirm").performClick()
        waitForTag("code")
        assertTrue(core.calls.isEmpty())
    }

    /** Dosya seçici açıkken ekran yeniden kurulur; dosya yine seçilen cihaza gider. */
    @Test fun theChosenDeviceSurvivesRecreation() {
        var request = -1
        val registry = object : ActivityResultRegistry() {
            override fun <I, O> onLaunch(requestCode: Int, contract: ActivityResultContract<I, O>, input: I, options: ActivityOptionsCompat?) {
                request = requestCode
            }
        }
        val owner = object : ActivityResultRegistryOwner { override val activityResultRegistry: ActivityResultRegistry = registry }
        val picked = File(dir, "secilen.txt").apply { writeText("x") }
        val restoration = StateRestorationTester(rule)
        state.start()
        restoration.setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides owner) { GuideTheme { GuideRoot(state) } }
        }
        waitForTag("tab_Contacts")
        rule.onNodeWithTag("tab_Contacts").performClick()
        waitForTag("person_d2")
        rule.onNodeWithTag("person_d2").performClick()
        rule.onNodeWithText("Dosya gönder").performScrollTo().performClick()
        rule.waitUntil(10_000) { request != -1 }
        restoration.emulateSavedInstanceStateRestore()
        rule.runOnUiThread { registry.dispatchResult(request, Uri.fromFile(picked)) }
        rule.waitUntil(10_000) { core.calls.isNotEmpty() }
        assertEquals(listOf("sendFile d2"), core.calls.toList())
    }
}
