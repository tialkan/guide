package tr.edu.aybu.guide

import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Duman testi: yerel çekirdek (.so) JNA ile yüklenir, profil açılır ve arayüz kurulum sihirbazını
 * ya da (zaten giriş yapılmışsa) ana sekmeleri çizer.
 */
@RunWith(AndroidJUnit4::class)
class SmokeTest {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()

    @Test
    fun coreLoadsAndUiRenders() {
        rule.waitUntil(15_000) {
            rule.onAllNodes(hasTestTag("setup")).fetchSemanticsNodes().isNotEmpty() ||
                rule.onAllNodes(hasTestTag("tab_Chats")).fetchSemanticsNodes().isNotEmpty()
        }
        check(rule.onAllNodesWithText("Başlatılamadı").fetchSemanticsNodes().isEmpty()) { "çekirdek başlatılamadı" }
    }
}
