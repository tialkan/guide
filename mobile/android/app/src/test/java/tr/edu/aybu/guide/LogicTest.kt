package tr.edu.aybu.guide

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import java.time.ZoneId
import java.time.ZonedDateTime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import tr.edu.aybu.guide.ui.Brand
import uniffi.guide_mobile_core.CertState
import uniffi.guide_mobile_core.ReceiptState
import uniffi.guide_mobile_core.Trust
import uniffi.guide_mobile_core.TrustReason

/** Örnekler iOS testleriyle (GUIDETests/LogicTests.swift) aynıdır. */
class LogicTest {
    private val now = ZonedDateTime.of(2026, 12, 16, 18, 30, 0, 0, ZoneId.of("Europe/Istanbul"))

    @Test fun deadlineReadsLikeIos() {
        assertEquals("Son alma: yarın 14.30" to Tone.Warn, deadline("2026-12-17T11:30:00Z", now))
        assertEquals("Son alma: bugün 18.40" to Tone.Warn, deadline("2026-12-16T15:40:00.123456Z", now))
        assertEquals("Son alma zamanı geçti" to Tone.Err, deadline("2026-12-16T15:29:00Z", now))
        assertEquals("Son alma: 21 Aralık 14.30" to Tone.Info, deadline("2026-12-21T11:30:00Z", now))
        assertNull(deadline("bozuk", now))
    }

    @Test fun changedDeviceNeedsItsOwnTick() {
        val list = listOf(
            Fake.pending(TrustReason.FIRST_MEETING, "yeni"),
            Fake.pending(TrustReason.KEY_CHANGED, "degisen", trust = Trust.CHANGED),
            Fake.pending(TrustReason.OWNER_CHANGED, "sahip", trust = Trust.CHANGED),
        )
        assertNull(approvals(list, emptySet()))
        assertNull(approvals(list, setOf("yeni", "degisen")))
        assertEquals(listOf("iz-yeni", "iz-degisen", "iz-sahip"), approvals(list, setOf("degisen", "sahip"))?.map { it.fingerprint })
        assertEquals(1, approvals(listOf(Fake.pending(TrustReason.NEW_GROUP_MEMBER, trust = Trust.KNOWN)), emptySet())?.size)
        assertTrue(trustButtons(list, TrustUse.SEND).declineFirst)
        assertFalse(trustButtons(list.take(1), TrustUse.RECEIVE).declineFirst)
    }

    @Test fun everyReasonHasItsOwnText() {
        val reasons = TrustReason.entries
        assertEquals(reasons.size, reasons.map { trustText(Fake.pending(it), "ben") }.toSet().size)
        assertEquals(reasons.size, reasons.map { trustTitle(listOf(Fake.pending(it))) }.toSet().size)
        assertTrue(trustText(Fake.pending(TrustReason.ADDITIONAL_DEVICE), "ben").startsWith("Ayşe hesabına yeni bir cihaz eklendi: Ayşe iPad."))
        assertTrue(trustText(Fake.pending(TrustReason.FIRST_MEETING, user = "ben"), "ben").startsWith("Hesabınıza yeni bir cihaz eklendi"))
        assertTrue(trustText(Fake.pending(TrustReason.OWNER_CHANGED, storedName = "Mehmet"), "ben").contains("Mehmet adıyla onaylamıştınız"))
        assertFalse(trustText(Fake.pending(TrustReason.NEW_GROUP_MEMBER, trust = Trust.KNOWN), "ben").contains("karşılaştırın"))
        assertTrue(trustText(Fake.pending(TrustReason.KEY_CHANGED, newMember = true), "ben").contains("gruba da yeni eklendi"))
    }

    @Test fun receiptAndSenderTexts() {
        fun sent(r: ReceiptState) = Fake.transfer("t", incoming = false, state = "DELIVERED", terminal = true, receipt = r)
        assertEquals("Teslim edildi", transferLabel(sent(ReceiptState.VERIFIED), false).first)
        assertNull(transferNote(sent(ReceiptState.VERIFIED)))
        assertNotNull(transferNote(sent(ReceiptState.UNCHECKED)))
        assertEquals("Makbuz doğrulanamadı" to Tone.Err, transferLabel(sent(ReceiptState.INVALID), false))
        val shared = listOf(sent(ReceiptState.VERIFIED), sent(ReceiptState.INVALID))
        assertEquals("1/2 cihaza teslim edildi", sharedState(shared, 2))
        assertEquals(ReceiptState.INVALID, notedTransfer(shared)?.receipt)
        assertEquals("Dosyayı gönderenden yeniden isteyin.", transferNote(Fake.transfer("t", state = "EXPIRED", terminal = true)))
        assertEquals(Tone.Warn, senderNote(Fake.transfer("t", senderTrust = Trust.NEW))?.second)
        assertEquals(Tone.Err, senderNote(Fake.transfer("t", senderTrust = Trust.CHANGED))?.second)
        assertNull(senderNote(Fake.transfer("t", senderTrust = Trust.KNOWN)))
        // Telefondan silinen dosya "Kaydedildi" görünmez.
        assertNotEquals("Kaydedildi", transferLabel(Fake.transfer("t", state = "DELIVERED", terminal = true), false).first)
    }

    @Test fun anErrorIsNotAnEmptyList() {
        assertEquals(Blank.LOADING, ListState().blank())
        assertEquals(Blank.FAILED, ListState(loaded = true, problem = "x").blank())
        assertEquals(Blank.NONE, ListState(loaded = true).blank())
        assertNull(failedNotice(0))
        assertTrue(failedNotice(3)!!.startsWith("3 mesaj doğrulanamadığı için gösterilmiyor."))
    }

    @Test fun certificateNotice() {
        assertNull(certNotice(CertState.VALID, "2027-01-05T10:00:00Z", now))
        assertTrue(certNotice(CertState.EXPIRING_SOON, "2027-01-05T10:00:00Z", now)!!.contains("5 Ocak günü bitiyor"))
        assertTrue(certNotice(CertState.EXPIRING_SOON, null, now)!!.contains("yakında bitiyor"))
        assertTrue(certNotice(CertState.EXPIRED, null, now)!!.contains("yeniden kaydedin"))
    }

    @Test fun restoreGoesOnOnlyWhileItCanHelp() {
        assertTrue(keepTrying("NETWORK", 100))
        assertTrue(keepTrying("http_503", 100))
        assertFalse(keepTrying("CERT_EXPIRED", 1))
        assertTrue(keepTrying("HTTP_403", 4))
        assertFalse(keepTrying("HTTP_403", 5))
        assertEquals(listOf(2_000L, 4_000L, 8_000L, 16_000L, 30_000L, 30_000L), generateSequence(nextPause(0)) { nextPause(it) }.take(6).toList())
    }

    @Test fun ticksAreReadableOnTheOutgoingBubble() {
        fun contrast(a: Color, b: Color): Double {
            val (hi, lo) = listOf(a.luminance() + 0.05, b.luminance() + 0.05).sortedDescending()
            return hi / lo
        }
        listOf(Brand.Bubble, Brand.BubbleDark).forEach {
            assertTrue(contrast(Brand.ReadTick, it) > 3.0)
            assertTrue(contrast(Color.White, it) > 4.5)
        }
    }
}
