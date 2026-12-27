package tr.edu.aybu.guide

import java.io.File
import java.nio.file.Files
import java.security.KeyStoreException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test
import uniffi.guide_mobile_core.SecretStoreException

class KeystoreSecretStoreTest {
    private class MemoryKey : SealKey {
        var key: SecretKey? = null
        var created = 0
        var locked = false
        override fun find(): SecretKey? = if (locked) throw KeyStoreException("kilitli") else key
        override fun create(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { key = it; created++ }
    }

    private val dir: File = Files.createTempDirectory("guide").toFile()
    private val key = MemoryKey()
    private val store = KeystoreSecretStore(dir, "default", key)

    @After fun clean() { dir.deleteRecursively() }

    @Test fun roundTrip() {
        assertNull(store.get("a"))
        assertEquals(0, key.created)
        store.set("a", byteArrayOf(1, 2, 3))
        store.set("b", byteArrayOf(4))
        assertEquals(1, key.created)
        assertArrayEquals(byteArrayOf(1, 2, 3), store.get("a"))
    }

    /** Kayıp anahtar "kilitli" değildir: Unavailable dönerse çekirdek yeniden kaydı da reddeder. */
    @Test fun aLostKeyIsAnErrorAndGetMakesNoNewOne() {
        store.set("a", byteArrayOf(1))
        key.key = null
        try { store.get("a"); fail() } catch (_: SecretStoreException.Failed) {}
        assertNull(key.key)
        assertEquals(1, key.created)
        // Yeniden kayıt yazınca depo yine çalışır.
        store.set("a", byteArrayOf(9))
        assertArrayEquals(byteArrayOf(9), store.get("a"))
    }

    @Test fun aLockedKeystoreIsNotALostKey() {
        store.set("a", byteArrayOf(1))
        key.locked = true
        try { store.get("a"); fail() } catch (_: SecretStoreException.Unavailable) {}
        try { store.set("a", byteArrayOf(2)); fail() } catch (_: SecretStoreException.Unavailable) {}
        assertEquals(1, key.created)
        key.locked = false
        assertArrayEquals(byteArrayOf(1), store.get("a"))
    }
}
