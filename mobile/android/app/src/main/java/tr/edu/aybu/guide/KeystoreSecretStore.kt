package tr.edu.aybu.guide

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.guide_mobile_core.SecretStore
import uniffi.guide_mobile_core.SecretStoreException

/** Mühür anahtarının durduğu yer; testler bellekteki bir anahtarla çalışır. */
interface SealKey {
    /** Var olan anahtar; yoksa null. Yeni anahtar üretmez. */
    fun find(): SecretKey?
    fun create(): SecretKey
}

/** Android Keystore'da üretilen, dışa aktarılamaz AES-256-GCM anahtarı. */
object KeystoreSealKey : SealKey {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "guide-secret-store-v1"

    override fun find(): SecretKey? =
        KeyStore.getInstance(PROVIDER).apply { load(null) }.getKey(ALIAS, null) as? SecretKey

    override fun create(): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return gen.generateKey()
    }
}

/**
 * Android Keystore tabanlı [SecretStore] (ADR 0011).
 *
 * - Anahtar: [KeystoreSealKey]. Yalnız `set` üretir: `get` sırasında anahtar yoksa eski kayıtlar açılamaz ve yeni bir
 *   anahtar bunu gizlerdi. Kayıp anahtar [SecretStoreException.Failed] döner, yeniden kayıt bunun üstüne yazar.
 * - Veri: `<filesDir>/secrets/<sha256(profil/öğe)>.bin` = sürüm(1) ‖ IV(12) ‖ şifreli metin+etiket.
 *   `profil/öğe` ek doğrulanmış veri (AAD) olarak bağlanır; dosyayı başka bir öğeye taşımak açmayı bozar.
 * - `set`: geçici dosyaya yaz, fsync, aynı dizinde atomik yeniden adlandırma.
 * - Keystore kullanılamıyorsa [SecretStoreException.Unavailable]; düz metin yedek YOKTUR.
 */
class KeystoreSecretStore(
    filesDir: File, private val profile: String, private val sealKey: SealKey = KeystoreSealKey,
) : SecretStore {
    private val dir = File(filesDir, "secrets")
    private val lock = Any()

    private fun unavailable(e: Throwable): Nothing =
        throw SecretStoreException.Unavailable("Android Keystore: ${e.javaClass.simpleName}")

    private fun <T> keystore(block: () -> T): T {
        try {
            return block()
        } catch (e: KeyStoreException) {
            unavailable(e)
        } catch (e: GeneralSecurityException) {
            unavailable(e)
        } catch (e: java.io.IOException) {
            unavailable(e)
        } catch (e: java.security.ProviderException) {
            unavailable(e)
        }
    }

    private fun aad(item: String) = "GUIDE/$profile/$item".toByteArray(Charsets.UTF_8)

    private fun file(item: String): File {
        val h = MessageDigest.getInstance("SHA-256").digest(aad(item))
        return File(dir, h.joinToString("") { "%02x".format(it) } + ".bin")
    }

    override fun get(item: String): ByteArray? = synchronized(lock) {
        val f = file(item)
        if (!f.exists()) return null
        val blob = try {
            f.readBytes()
        } catch (e: java.io.IOException) {
            throw SecretStoreException.Failed("okunamadı: ${e.message}")
        }
        if (blob.size < 1 + IV + 16 || blob[0] != VERSION) throw SecretStoreException.Failed("bozuk kayıt: $item")
        val k = keystore { sealKey.find() } ?: throw SecretStoreException.Failed("anahtar yok: $item")
        try {
            val c = Cipher.getInstance(TRANSFORM)
            c.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, blob, 1, IV))
            c.updateAAD(aad(item))
            c.doFinal(blob, 1 + IV, blob.size - 1 - IV)
        } catch (e: UserNotAuthenticatedException) {
            unavailable(e)
        } catch (e: GeneralSecurityException) {
            throw SecretStoreException.Failed("çözülemedi: $item (${e.javaClass.simpleName})")
        }
    }

    override fun set(item: String, value: ByteArray): Unit = synchronized(lock) {
        val k = keystore { sealKey.find() ?: sealKey.create() }
        val sealed = try {
            val c = Cipher.getInstance(TRANSFORM)
            c.init(Cipher.ENCRYPT_MODE, k)
            c.updateAAD(aad(item))
            val ct = c.doFinal(value)
            val iv = c.iv
            check(iv.size == IV)
            byteArrayOf(VERSION) + iv + ct
        } catch (e: GeneralSecurityException) {
            throw SecretStoreException.Failed("şifrelenemedi: ${e.javaClass.simpleName}")
        }
        try {
            if (!dir.isDirectory && !dir.mkdirs()) throw java.io.IOException("dizin oluşturulamadı")
            val dst = file(item)
            val tmp = File(dir, dst.name + ".tmp")
            FileOutputStream(tmp).use { out ->
                out.write(sealed)
                out.fd.sync()
            }
            Files.move(tmp.toPath(), dst.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: java.io.IOException) {
            throw SecretStoreException.Failed("yazılamadı: ${e.message}")
        }
    }

    override fun delete(item: String): Unit = synchronized(lock) {
        val f = file(item)
        if (f.exists() && !f.delete()) throw SecretStoreException.Failed("silinemedi: $item")
    }

    private companion object {
        const val TRANSFORM = "AES/GCM/NoPadding"
        const val IV = 12
        const val VERSION: Byte = 1
    }
}
